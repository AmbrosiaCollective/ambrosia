// Authored PE64/C++ analysis fixture; never a replacement runtime or game probe.
using Word = unsigned int;
using AddressWord = unsigned long long;
using TlsCallback = void (*)(void*, Word, void*);

extern "C" __declspec(dllimport) int FixtureMayFail(int value);

extern "C" {
volatile Word FixtureValue = 0x12345678;
volatile Word* FixturePointer = &FixtureValue;
volatile Word FixtureCleanupCount = 0;
Word _tls_index = 0;

#pragma section(".tls", read, write)
#pragma section(".tls$ZZZ", read, write)
__declspec(allocate(".tls")) char FixtureTlsStart = 0;
__declspec(thread) volatile Word FixtureTlsValue = 5;
__declspec(allocate(".tls$ZZZ")) char FixtureTlsEnd = 0;
}

class Counter {
public:
    virtual int step(int value) {
        return value + 2;
    }
};

class DerivedCounter : public Counter {
public:
    DerivedCounter() {
        FixtureCleanupCount = FixtureCleanupCount + 2;
    }

    int step(int value) override {
        return value + 7;
    }
};

DerivedCounter fixture_counter;

class Cleanup {
public:
    ~Cleanup() noexcept {
        FixtureCleanupCount = FixtureCleanupCount + 1;
    }
};

extern "C" __declspec(noinline) int FixtureDispatch(void* object, int value) {
    auto* counter = static_cast<Counter*>(object);
    Cleanup cleanup;
    try {
        FixtureTlsValue = FixtureTlsValue + 1;
        return counter->step(value) + FixtureMayFail(value)
            + static_cast<int>(*FixturePointer & 255);
    } catch (...) {
        return -11;
    }
}

extern "C" void FixtureTlsCallback(void*, Word reason, void*) {
    if (reason == 1 || reason == 2) {
        FixtureTlsValue = 9;
    }
}

struct TlsDirectory {
    AddressWord start;
    AddressWord end;
    AddressWord index;
    AddressWord callbacks;
    Word zero_fill;
    Word characteristics;
};

#pragma section(".CRT$XLB", read)
#pragma section(".rdata$TLS", read)
extern "C" {
__declspec(allocate(".CRT$XLB")) TlsCallback const FixtureTlsCallbacks[] = {
    FixtureTlsCallback, nullptr
};
__declspec(allocate(".rdata$TLS")) extern const TlsDirectory _tls_used = {
    reinterpret_cast<AddressWord>(&FixtureTlsStart),
    reinterpret_cast<AddressWord>(&FixtureTlsEnd),
    reinterpret_cast<AddressWord>(&_tls_index),
    reinterpret_cast<AddressWord>(&FixtureTlsCallbacks), 0, 0
};

int FixtureEntry() {
    return FixtureDispatch(&fixture_counter, 4);
}
}
