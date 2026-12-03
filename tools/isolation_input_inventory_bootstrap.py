"""Data-only inventory sandbox. Original strict controls with bounded long-read CPU budget."""
import ctypes
import errno
import json
import os
from pathlib import Path
import resource
import runpy
import socket
import subprocess
import sys


def restrict():
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (600, 660))
    resource.setrlimit(resource.RLIMIT_FSIZE, (8 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    if libc.prctl(38, 1, 0, 0, 0):  # PR_SET_NO_NEW_PRIVS
        raise RuntimeError('Could not enable no_new_privs')
    lib = ctypes.CDLL('libseccomp.so.2', use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_rule_add.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    ctx = lib.seccomp_init(0x7FFF0000)  # SCMP_ACT_ALLOW
    if not ctx:
        raise RuntimeError('Could not create seccomp filter')
    blocked = '''socket socketpair connect bind listen accept accept4 sendto sendmsg sendmmsg
    recvfrom recvmsg recvmmsg execve execveat fork vfork clone clone3 ptrace process_vm_readv
    process_vm_writev pidfd_getfd mount umount2 unshare setns bpf perf_event_open keyctl
    add_key request_key kexec_load init_module finit_module delete_module reboot
    io_uring_setup io_uring_enter io_uring_register open_by_handle_at name_to_handle_at'''.split()
    try:
        for name in blocked:
            num = lib.seccomp_syscall_resolve_name(name.encode())
            if num >= 0 and lib.seccomp_rule_add(ctx, 0x00050000 | errno.EPERM, num, 0):
                raise RuntimeError('Could not restrict syscall: ' + name)
        if lib.seccomp_load(ctx):
            raise RuntimeError('Could not activate seccomp filter')
    finally:
        lib.seccomp_release(ctx)
    return blocked


def self_check():
    checks = {
        'inventory_cpu_budget': resource.getrlimit(resource.RLIMIT_CPU) == (600, 660),
        'inventory_address_budget': resource.getrlimit(resource.RLIMIT_AS) == (512 * 1024 * 1024,) * 2,
        'inventory_file_budget': resource.getrlimit(resource.RLIMIT_FSIZE) == (8 * 1024 * 1024,) * 2,
    }
    for path in ('/home', '/root', '/run', '/etc', '/host'):
        checks['hidden:' + path] = not Path(path).exists()
    checks['clean_environment'] = set(os.environ) <= {'PATH', 'HOME', 'TMPDIR', 'LANG', 'LC_ALL', 'PYTHONHASHSEED', 'PWD'}
    checks['private_pid_namespace'] = os.getpid() <= 4
    try:
        sock = socket.socket()
    except PermissionError:
        checks['socket_denied'] = True
    else:
        sock.close()
        checks['socket_denied'] = False
    try:
        subprocess.run(['/usr/bin/true'], check=True)
    except PermissionError:
        checks['process_execution_denied'] = True
    else:
        checks['process_execution_denied'] = False
    try:
        Path('/src/.sandbox-write-probe').write_text('probe', encoding='utf-8', newline='\n')
    except OSError as e:
        checks['source_read_only'] = e.errno == errno.EROFS
    else:
        checks['source_read_only'] = False
    dest = Path('/work/tmp/self-check')
    dest.write_text('synthetic', encoding='utf-8', newline='\n')
    checks['scratch_writable'] = dest.read_text() == 'synthetic'
    dest.unlink()
    if not all(checks.values()):
        raise RuntimeError('Sandbox self-check failed: ' + json.dumps({'checks': checks, 'environment_keys': sorted(os.environ)}))
    return checks


def main():
    args = sys.argv[1:]
    if not args:
        raise RuntimeError('No reviewed entrypoint supplied')
    blocked = restrict()
    checks = self_check()  # Fail closed before every run, even after the initial probe.
    print('ISOLATION ' + json.dumps({'checks': checks, 'blocked_syscalls': blocked}), flush=True)
    if args == ['--self-check']:
        return
    entry = Path(args[0]).resolve()
    if not (entry.is_relative_to('/src') or entry.is_relative_to('/review')) or not entry.is_file():
        raise RuntimeError('Entrypoint must be a reviewed file under /src or /review')
    sys.dont_write_bytecode = True
    sys.argv = args
    runpy.run_path(str(entry), run_name='__main__')


if __name__ == '__main__':
    main()
