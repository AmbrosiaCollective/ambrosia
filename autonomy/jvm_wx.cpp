// A fixed interpreted-JVM code-cache adapter. Synthetic/profile validation is
// required before use. No page is ever requested writable and executable.
#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <dlfcn.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

namespace {
constexpr std::uintptr_t cache_base = 0x500000000000ULL;
constexpr std::size_t cache_size = 16U * 1024U * 1024U;
constexpr std::size_t auxiliary_size = 2U * 1024U * 1024U;
constexpr std::size_t main_cache_size = 8U * 1024U * 1024U;
constexpr std::size_t page_size = 4096;
using Sigaction = int (*)(int, const struct sigaction*, struct sigaction*);
Sigaction real_sigaction = nullptr;
std::atomic<bool> active{false};
std::atomic<bool> reserved{false};
std::atomic<bool> main_reserved{false};
std::atomic<std::size_t> auxiliary_used{0};
std::atomic<std::uintptr_t> chained_handler{0};
std::atomic<int> chained_flags{0};

void diagnostic(const char* text, std::size_t length) {
    const auto written = write(STDERR_FILENO, text, length);
    (void)written;
}

bool in_cache(void* address, std::size_t length) {
    const auto value = reinterpret_cast<std::uintptr_t>(address);
    return length > 0 && length <= cache_size && value >= cache_base
        && value - cache_base <= cache_size - length;
}

void protection_fault(int signal, siginfo_t* information, void* context) {
    const int saved_error = errno;
    auto* machine = static_cast<ucontext_t*>(context);
    const auto fault = reinterpret_cast<std::uintptr_t>(information->si_addr);
    const auto error = static_cast<unsigned long>(machine->uc_mcontext.gregs[REG_ERR]);
    if (reserved.load(std::memory_order_acquire) && fault >= cache_base
            && fault < cache_base + cache_size && (error & (2U | 16U)) != 0) {
        const auto page = fault & ~(page_size - 1);
        const int mode = (error & 16U) != 0 ? PROT_READ | PROT_EXEC : PROT_READ | PROT_WRITE;
        if (syscall(SYS_mprotect, reinterpret_cast<void*>(page), page_size, mode) == 0) {
            errno = saved_error;
            return;
        }
    }
    const auto handler = chained_handler.load(std::memory_order_acquire);
    if (handler > 1) {
        errno = saved_error;
        if ((chained_flags.load(std::memory_order_acquire) & SA_SIGINFO) != 0) {
            reinterpret_cast<void (*)(int, siginfo_t*, void*)>(handler)(signal, information, context);
        } else {
            reinterpret_cast<void (*)(int)>(handler)(signal);
        }
        return;
    }
    // A synchronous memory fault cannot safely resume under SIG_IGN.
    struct sigaction action{};
    action.sa_handler = SIG_DFL;
    real_sigaction(SIGSEGV, &action, nullptr);
    syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), SIGSEGV);
}

__attribute__((constructor)) void initialize() {
    void* empty_path = reinterpret_cast<void*>(syscall(SYS_mmap,
        reinterpret_cast<void*>(0x10000), page_size, PROT_READ,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0));
    if (empty_path != reinterpret_cast<void*>(0x10000)) {
        _exit(125);
    }
    char executable[128]{};
    const auto count = readlink("/proc/self/exe", executable, sizeof(executable) - 1);
    if (count <= 0 || std::strcmp(executable, "/jdk/bin/java") != 0) {
        return;
    }
    real_sigaction = reinterpret_cast<Sigaction>(dlsym(RTLD_NEXT, "sigaction"));
    if (real_sigaction == nullptr) {
        _exit(125);
    }
    struct sigaction action{};
    action.sa_sigaction = protection_fault;
    action.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;
    sigemptyset(&action.sa_mask);
    if (real_sigaction(SIGSEGV, &action, nullptr) != 0) {
        _exit(125);
    }
    void* cache = reinterpret_cast<void*>(syscall(SYS_mmap,
        reinterpret_cast<void*>(cache_base), cache_size, PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0));
    if (cache != reinterpret_cast<void*>(cache_base)) {
        _exit(125);
    }
    reserved.store(true, std::memory_order_release);
    active.store(true, std::memory_order_release);
    const char message[] = "Interpreted JVM W^X adapter armed\n";
    diagnostic(message, sizeof(message) - 1);
}
}

extern "C" int execve(const char* path, char* const arguments[], char* const environment[]) noexcept {
    int descriptor = -1;
    if (std::strcmp(path, "/jdk/bin/java") == 0) {
        descriptor = 509;
    } else if (std::strcmp(path, "/jdk/lib/jspawnhelper") == 0) {
        descriptor = 510;
    } else if (std::strcmp(path, "/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile") == 0) {
        descriptor = 511;
    }
    if (descriptor < 0) {
        const char message[] = "Denied unlisted executable request\n";
        diagnostic(message, sizeof(message) - 1);
        errno = EPERM;
        return -1;
    }
    const char message[] = "Accepted fixed executable descriptor request\n";
    diagnostic(message, sizeof(message) - 1);
    return static_cast<int>(syscall(SYS_execveat, descriptor,
        reinterpret_cast<const char*>(0x10000), arguments, environment, 0x1000));
}

extern "C" int execvp(const char* path, char* const arguments[]) noexcept {
    return execve(path, arguments, environ);
}

extern "C" int execvpe(const char* path, char* const arguments[], char* const environment[]) noexcept {
    return execve(path, arguments, environment);
}

extern "C" void* mmap(void* address, std::size_t length, int protection,
                      int flags, int descriptor, off_t offset) noexcept {
    if (active.load(std::memory_order_acquire)) {
        if (length >= main_cache_size && protection == PROT_NONE) {
            char message[128];
            const int count = std::snprintf(message, sizeof(message),
                "Reservation bytes=%zu flags=%x null=%d\n", length, flags, address == nullptr);
            diagnostic(message, static_cast<std::size_t>(count));
        }
        if (address == nullptr && length >= main_cache_size && length <= main_cache_size + 1024U * 1024U
                && protection == PROT_NONE
                && descriptor == -1 && (flags & MAP_ANONYMOUS) != 0) {
            bool expected = false;
            if (main_reserved.compare_exchange_strong(expected, true)) {
                address = reinterpret_cast<void*>(cache_base + auxiliary_size);
                flags = (flags & ~MAP_FIXED_NOREPLACE) | MAP_FIXED;
            }
        }
        if (address == nullptr && length > 0 && length <= 65536
                && protection == (PROT_READ | PROT_WRITE) && descriptor == -1
                && (flags & MAP_ANONYMOUS) != 0) {
            const auto rounded = (length + page_size - 1) & ~(page_size - 1);
            const auto used = auxiliary_used.fetch_add(rounded);
            if (used <= auxiliary_size - rounded) {
                address = reinterpret_cast<void*>(cache_base + used);
                flags = (flags & ~MAP_FIXED_NOREPLACE) | MAP_FIXED;
            }
        }
        if ((protection & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
            if (!in_cache(address, length)) {
                const char message[] = "Rejected executable mmap outside interpreter cache\n";
                diagnostic(message, sizeof(message) - 1);
                errno = EPERM;
                return MAP_FAILED;
            }
            protection &= ~PROT_EXEC;
        }
    }
    return reinterpret_cast<void*>(syscall(SYS_mmap, address, length, protection,
                                           flags, descriptor, offset));
}

extern "C" void* mmap64(void* address, std::size_t length, int protection,
                        int flags, int descriptor, off64_t offset) noexcept {
    return mmap(address, length, protection, flags, descriptor, static_cast<off_t>(offset));
}

extern "C" int mprotect(void* address, std::size_t length, int protection) noexcept {
    if (active.load(std::memory_order_acquire) && (protection & PROT_EXEC) != 0) {
        char message[128];
        const int count = std::snprintf(message, sizeof(message),
            "Executable protection bytes=%zu mode=%x in_cache=%d\n", length, protection, in_cache(address, length));
        diagnostic(message, static_cast<std::size_t>(count));
    }
    if (active.load(std::memory_order_acquire)
            && (protection & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC)) {
        if (!in_cache(address, length)) {
            errno = EPERM;
            return -1;
        }
        protection &= ~PROT_EXEC;
    }
    return static_cast<int>(syscall(SYS_mprotect, address, length, protection));
}

extern "C" int sigaction(int signal, const struct sigaction* action,
                         struct sigaction* previous) noexcept {
    if (signal != SIGSEGV || !active.load(std::memory_order_acquire)) {
        auto implementation = real_sigaction;
        if (implementation == nullptr) {
            implementation = reinterpret_cast<Sigaction>(dlsym(RTLD_NEXT, "sigaction"));
        }
        if (implementation == nullptr) {
            errno = ENOSYS;
            return -1;
        }
        return implementation(signal, action, previous);
    }
    if (previous != nullptr) {
        *previous = {};
        previous->sa_flags = chained_flags.load(std::memory_order_acquire);
        previous->sa_sigaction = reinterpret_cast<void (*)(int, siginfo_t*, void*)>(
            chained_handler.load(std::memory_order_acquire));
        sigemptyset(&previous->sa_mask);
    }
    if (action != nullptr) {
        if ((action->sa_flags & (SA_RESETHAND | SA_NODEFER)) != 0) {
            errno = ENOTSUP;
            return -1;
        }
        chained_flags.store(action->sa_flags, std::memory_order_release);
        chained_handler.store(reinterpret_cast<std::uintptr_t>(action->sa_sigaction),
                              std::memory_order_release);
    }
    return 0;
}
