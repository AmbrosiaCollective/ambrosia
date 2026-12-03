# Separate large-database whole-module profile; all smaller profiles remain unchanged.
# Bounded CPU/database-file resources and fixed whole-module inputs/scripts differ.
"""Fixed static-analysis bootstrap. No caller-supplied Java class or CPU payload."""
import ctypes
import errno
import hashlib
import json
import mmap
import os
from pathlib import Path
import resource
import re
import socket
import subprocess
import sys


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def install_landlock():
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    require(libc.prctl(38, 1, 0, 0, 0) == 0, 'no_new_privs unavailable')
    require(libc.syscall(444, 0, 0, 1) >= 1, 'Landlock unavailable')

    class RuleSet(ctypes.Structure):
        _fields_ = [('handled_access_fs', ctypes.c_uint64)]

    class PathRule(ctypes.Structure):
        _pack_ = 1
        _fields_ = [('allowed_access', ctypes.c_uint64), ('parent_fd', ctypes.c_int32)]

    ruleset = RuleSet(1 | 2)  # EXECUTE and WRITE_FILE, supported by ABI1.
    descriptor = libc.syscall(444, ctypes.byref(ruleset), ctypes.sizeof(ruleset), 0)
    require(descriptor >= 0, 'Landlock ruleset creation failed')
    try:
        allowed = ['/jdk/bin/java', '/jdk/lib/jspawnhelper',
                   '/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile',
                   '/lib64/ld-linux-x86-64.so.2']
        for path, access in [(path, 1) for path in allowed] + [('/state', 2), ('/output', 2), ('/dev/null', 2)]:
            parent = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                rule = PathRule(access, parent)
                require(libc.syscall(445, descriptor, 1, ctypes.byref(rule), 0) == 0,
                        'Landlock execute allowlist failed')
            finally:
                os.close(parent)
        require(libc.syscall(446, descriptor, 0) == 0, 'Landlock enforcement failed')
    finally:
        os.close(descriptor)


def install_seccomp():
    library = ctypes.CDLL('libseccomp.so.2', use_errno=True)
    library.seccomp_init.argtypes = [ctypes.c_uint32]
    library.seccomp_init.restype = ctypes.c_void_p
    library.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    library.seccomp_syscall_resolve_name.restype = ctypes.c_int
    library.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    library.seccomp_rule_add.restype = ctypes.c_int
    library.seccomp_rule_add_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32,
                                              ctypes.c_int, ctypes.c_uint, ctypes.c_void_p]
    library.seccomp_rule_add_array.restype = ctypes.c_int
    library.seccomp_load.argtypes = [ctypes.c_void_p]
    library.seccomp_load.restype = ctypes.c_int
    library.seccomp_release.argtypes = [ctypes.c_void_p]

    class Compare(ctypes.Structure):
        _fields_ = [('arg', ctypes.c_uint), ('op', ctypes.c_int),
                    ('datum_a', ctypes.c_uint64), ('datum_b', ctypes.c_uint64)]

    context = library.seccomp_init(0x7fff0000)
    require(bool(context), 'seccomp initialization failed')
    try:
        names = '''socket connect bind listen accept accept4 sendto sendmsg sendmmsg
            recvfrom recvmsg recvmmsg ptrace process_vm_readv process_vm_writev pidfd_getfd
            mount umount2 unshare setns bpf perf_event_open keyctl add_key request_key
            kexec_load init_module finit_module delete_module reboot memfd_create
            io_uring_setup io_uring_enter io_uring_register open_by_handle_at name_to_handle_at
            shmget shmat shmctl userfaultfd process_madvise'''.split()
        for name in names:
            number = library.seccomp_syscall_resolve_name(name.encode())
            if number >= 0:
                require(library.seccomp_rule_add(context, 0x50000 | errno.EPERM, number, 0) == 0,
                        'seccomp deny rule failed')
        number = library.seccomp_syscall_resolve_name(b'clone3')
        require(library.seccomp_rule_add(context, 0x50000 | errno.ENOSYS, number, 0) == 0,
                'clone3 fallback rule failed')
        # Only immutable inherited O_PATH descriptors 509..511 can be executed.
        # The pathname must point to a protected, permanently empty low page.
        for name in ('execve', 'mremap', 'remap_file_pages'):
            number = library.seccomp_syscall_resolve_name(name.encode())
            require(library.seccomp_rule_add(context, 0x50000 | errno.EPERM, number, 0) == 0,
                    'execution/mapping restriction failed')
        number = library.seccomp_syscall_resolve_name(b'close_range')
        require(library.seccomp_rule_add(context, 0x50000 | errno.ENOSYS, number, 0) == 0,
                'close_range fallback failed')

        def deny_where(name, conditions):
            number = library.seccomp_syscall_resolve_name(name.encode())
            array = (Compare * len(conditions))(*conditions)
            require(library.seccomp_rule_add_array(context, 0x50000 | errno.EPERM,
                    number, len(conditions), array) == 0, 'fixed descriptor/page restriction failed')

        deny_where('socketpair', [Compare(0, 1, 1, 0)])
        for socket_type in (0, *range(2, 16)):
            deny_where('socketpair', [Compare(1, 7, 15, socket_type)])
        deny_where('socketpair', [Compare(2, 1, 0, 0)])

        for condition in (Compare(0, 2, 509, 0), Compare(0, 6, 511, 0),
                          Compare(1, 1, 0x10000, 0), Compare(4, 1, 0x1000, 0)):
            deny_where('execveat', [condition])
        for descriptor in (509, 510, 511):
            deny_where('close', [Compare(0, 4, descriptor, 0)])
            for name in ('dup2', 'dup3'):
                deny_where(name, [Compare(1, 4, descriptor, 0)])
            deny_where('fcntl', [Compare(0, 4, descriptor, 0), Compare(1, 4, 2, 0)])
            deny_where('ioctl', [Compare(0, 4, descriptor, 0)])
        deny_where('munmap', [Compare(0, 3, 0x10fff, 0)])
        deny_where('mmap', [Compare(0, 3, 0x10fff, 0), Compare(3, 7, 0x10, 0x10)])
        for name in ('mprotect', 'pkey_mprotect'):
            if library.seccomp_syscall_resolve_name(name.encode()) >= 0:
                deny_where(name, [Compare(0, 3, 0x10fff, 0), Compare(2, 7, 2, 2)])
        for syscall_name, argument in (('mmap', 2), ('mprotect', 2), ('pkey_mprotect', 2)):
            number = library.seccomp_syscall_resolve_name(syscall_name.encode())
            if number < 0:
                continue
            comparison = Compare(argument, 7, 6, 6)  # MASKED_EQ: PROT_WRITE | PROT_EXEC.
            require(library.seccomp_rule_add_array(context, 0x50000 | errno.EPERM,
                    number, 1, ctypes.byref(comparison)) == 0, 'WX rule failed')
        # Only the fixed 16 MiB interpreter code cache may change to executable,
        # one private page at a time. Every simultaneous WX request still fails.
        comparisons_outside = (
            (Compare(2, 7, 4, 4), Compare(0, 2, 0x500000000000, 0)),
            (Compare(2, 7, 4, 4), Compare(0, 6, 0x500000000000 + 16 * 1024**2 - 4096, 0)),
            (Compare(2, 7, 4, 4), Compare(1, 6, 4096, 0)))
        for syscall_name in ('mprotect', 'pkey_mprotect'):
            number = library.seccomp_syscall_resolve_name(syscall_name.encode())
            if number >= 0:
                for pair in comparisons_outside:
                    array = (Compare * 2)(*pair)
                    require(library.seccomp_rule_add_array(context, 0x50000 | errno.EPERM,
                            number, 2, array) == 0, 'executable transition rule failed')
        comparisons = (Compare * 2)(Compare(2, 7, 4, 4), Compare(3, 7, 0x20, 0x20))
        number = library.seccomp_syscall_resolve_name(b'mmap')
        require(library.seccomp_rule_add_array(context, 0x50000 | errno.EPERM,
                number, 2, comparisons) == 0, 'anonymous executable map rule failed')
        require(library.seccomp_load(context) == 0, 'seccomp load failed')
    finally:
        library.seccomp_release(context)


def main():
    require(len(sys.argv) == 6 and sys.argv[1] in ('--self-check', 'import', 'analyze', 'inspect'),
            'expected fixed whole-module operation')
    mode, filename, input_hash, request_hash, seconds_text = sys.argv[1:]
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', filename) is not None,
            'invalid module filename')
    require(all(re.fullmatch(r'[0-9a-f]{64}', value) for value in (input_hash, request_hash)),
            'invalid fixed input identity')
    analysis_seconds = int(seconds_text)
    require(1 <= analysis_seconds <= 300, 'analysis slice exceeds bound')
    require(sys.platform == 'linux' and os.uname().machine == 'x86_64', 'unsupported host ABI')
    for kind, value in ((resource.RLIMIT_AS, 64 * 1024**3),
                        (resource.RLIMIT_DATA, 8 * 1024**3),
                        (resource.RLIMIT_STACK, 8 * 1024**2),
                        (resource.RLIMIT_MEMLOCK, 0), (resource.RLIMIT_NPROC, 64),
                        (resource.RLIMIT_FSIZE, 1024 * 1024**2),
                        (resource.RLIMIT_NOFILE, 512), (resource.RLIMIT_CORE, 0)):
        resource.setrlimit(kind, (value, value))
    resource.setrlimit(resource.RLIMIT_CPU, (900, 960))
    executables = ('/jdk/bin/java', '/jdk/lib/jspawnhelper',
                   '/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile')
    for expected, path in enumerate(executables, 509):
        descriptor = os.open(path, os.O_PATH)
        try:
            os.fstat(expected)
        except OSError as error:
            require(error.errno == errno.EBADF, 'fixed executable descriptor unavailable')
        else:
            raise RuntimeError('fixed executable descriptor collision')
        os.dup2(descriptor, expected, inheritable=True)
        os.close(descriptor)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
    libc.mmap.restype = ctypes.c_void_p
    require(libc.mmap(0x10000, 4096, 1, 0x100022, -1, 0) == 0x10000,
            'protected empty pathname page unavailable')
    install_landlock()
    install_seccomp()
    checks = {}
    for path in ('/home', '/root', '/run', '/etc', '/host', '/dev/dri'):
        checks['hidden:' + path] = not Path(path).exists()
    checks['private_pid_namespace'] = os.getpid() <= 4
    checks['private_hostname'] = os.uname().nodename == 'analysis'
    allowed_environment = {'PATH', 'HOME', 'TMPDIR', 'LANG', 'LC_ALL', 'PWD'}
    checks['clean_environment'] = set(os.environ) <= allowed_environment
    checks['task_limit'] = resource.getrlimit(resource.RLIMIT_NPROC) == (64, 64)
    checks['memory_limit'] = resource.getrlimit(resource.RLIMIT_AS) == (64 * 1024**3,) * 2
    checks['data_limit'] = resource.getrlimit(resource.RLIMIT_DATA) == (8 * 1024**3,) * 2
    checks['no_core'] = resource.getrlimit(resource.RLIMIT_CORE) == (0, 0)
    checks['fixed_executable_descriptors'] = all(os.fstat(index).st_ino == Path(path).stat().st_ino
                                               for index, path in enumerate(executables, 509))
    checks['empty_path_page'] = ctypes.string_at(0x10000, 4096) == b'\0' * 4096
    try:
        os.close(509)
    except PermissionError:
        checks['executable_descriptor_immutable'] = True
    else:
        checks['executable_descriptor_immutable'] = False
    libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    checks['empty_page_write_denied'] = libc.mprotect(0x10000, 4096, 3) == -1 and ctypes.get_errno() == errno.EPERM
    try:
        descriptor = os.open('/proc/self/mem', os.O_RDWR)
    except PermissionError:
        checks['self_memory_write_denied'] = True
    else:
        os.close(descriptor)
        checks['self_memory_write_denied'] = False
    checks['file_limit'] = resource.getrlimit(resource.RLIMIT_FSIZE) == (1024 * 1024**2,) * 2
    checks['descriptor_limit'] = resource.getrlimit(resource.RLIMIT_NOFILE) == (512, 512)
    for label, path in (('input_read_only', '/input/modules/' + filename),
                        ('script_read_only', '/scripts/WholeModule.java'),
                        ('jdk_read_only', '/jdk/bin/java'),
                        ('ghidra_read_only', '/ghidra/Ghidra/application.properties')):
        try:
            with Path(path).open('ab'):
                pass
        except OSError as error:
            checks[label] = error.errno in (errno.EROFS, errno.EACCES) and bool(
                os.statvfs(path).f_flag & os.ST_RDONLY)
        else:
            checks[label] = False
    try:
        connection = socket.socket()
    except PermissionError:
        checks['network_denied'] = True
    else:
        connection.close()
        checks['network_denied'] = False
    first, second = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        require(os.write(first.fileno(), b'bounded') == 7, 'anonymous pair write failed')
        checks['anonymous_pair_only'] = os.read(second.fileno(), 7) == b'bounded'
    finally:
        first.close()
        second.close()
    try:
        invalid_pair = socket.socketpair(socket.AF_INET, socket.SOCK_STREAM)
    except PermissionError:
        checks['network_pair_denied'] = True
    else:
        for connection in invalid_pair:
            connection.close()
        checks['network_pair_denied'] = False
    try:
        subprocess.run(['/usr/bin/true'], check=True)
    except PermissionError:
        checks['unlisted_exec_denied'] = True
    else:
        checks['unlisted_exec_denied'] = False
    try:
        allocation = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    except PermissionError:
        checks['wx_denied'] = True
    else:
        allocation.close()
        checks['wx_denied'] = False
    probe = Path('/output/guard-probe')
    probe.write_bytes(b'bounded')
    checks['output_writable'] = probe.read_bytes() == b'bounded'
    probe.unlink()
    status = Path('/proc/self/status').read_text().splitlines()
    checks['capabilities_dropped'] = any(line.startswith('CapEff:') and int(line.split()[1], 16) == 0 for line in status)
    checks['no_new_privileges'] = any(line.split() == ['NoNewPrivs:', '1'] for line in status)
    checks['whole_cpu_budget'] = resource.getrlimit(resource.RLIMIT_CPU) == (900, 960)
    input_path = Path('/input/modules') / filename
    information = input_path.stat()
    checks['whole_input_bounded'] = (input_path.is_file() and information.st_nlink == 1
                                    and 0 < information.st_size <= 256 * 1024**2)
    hasher = hashlib.sha256()
    with input_path.open('rb') as stream:
        checks['whole_input_PE'] = stream.read(2) == b'MZ'
        stream.seek(0)
        while chunk := stream.read(1024 * 1024):
            hasher.update(chunk)
    checks['whole_input_hash'] = hasher.hexdigest() == input_hash
    request_path = Path('/input/request.json')
    info = request_path.stat()
    checks['request_bounded'] = (request_path.is_file() and info.st_nlink == 1
                                 and 0 < info.st_size <= 1024 * 1024)
    require(checks['request_bounded'], 'request exceeds bounded domain')
    request_bytes = request_path.read_bytes()
    checks['request_hash'] = hashlib.sha256(request_bytes).hexdigest() == request_hash
    request = json.loads(request_bytes)
    checks['request_matches_input'] = (request['schema'] == 1 and request['module']['name'] == filename
                                      and request['module']['sha256'] == input_hash
                                      and request['module']['bytes'] == information.st_size)
    try:
        with request_path.open('ab'):
            pass
    except OSError as error:
        checks['request_read_only'] = error.errno in (errno.EROFS, errno.EACCES) and bool(
            os.statvfs(request_path).f_flag & os.ST_RDONLY)
    else:
        checks['request_read_only'] = False
    checks['input_directory_read_only'] = bool(os.statvfs('/input').f_flag & os.ST_RDONLY)
    print(json.dumps({'ghidra_guards': checks}), flush=True)
    require(all(checks.values()), 'whole-module self-check failed')
    if mode == '--self-check':
        return
    selected_names = list(request.get('batch_requests', {filename: request}))
    require(1 <= len(selected_names) <= 64 and filename in selected_names,
            'invalid fixed module batch')
    require(all(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', name)
                and (Path('/input/modules') / name).is_file() for name in selected_names),
            'batch module outside fixed input mount')
    args = ['/jdk/bin/java', '-Xint', '-Xms64M', '-Xmx2G', '-Xshare:off',
        '-XX:ReservedCodeCacheSize=8m', '-XX:InitialCodeCacheSize=8m', '-XX:-SegmentedCodeCache',
        '-XX:-UseLargePages', '-XX:-UsePerfData', '-XX:+DisableAttachMechanism',
        '-XX:ActiveProcessorCount=2', '-Djava.awt.headless=true',
        '-Djava.system.class.loader=ghidra.GhidraClassLoader',
        '-Djdk.lang.Process.launchMechanism=FORK', '-Dfile.encoding=UTF8',
        '-Duser.home=/state/home', '-Duser.name=analysis', '-Duser.language=en', '-Duser.country=US',
        '-Djava.io.tmpdir=/state/tmp', '-Djdk.net.hosts.file=/state/hosts',
        '-Dapplication.settingsdir=/state/settings', '-Dapplication.cachedir=/state/cache',
        '-Dapplication.tempdir=/state/tmp', '-Djavax.xml.accessExternalDTD=',
        '-Djavax.xml.accessExternalSchema=', '-Djavax.xml.accessExternalStylesheet=',
        '--enable-native-access=ALL-UNNAMED', '--sun-misc-unsafe-memory-access=allow',
        '-cp', '/ghidra/Ghidra/Framework/Utility/lib/Utility.jar', 'ghidra.Ghidra',
        'ghidra.app.util.headless.AnalyzeHeadless', '/state/projects', 'Recovery']
    if mode == 'import':
        args += ['-import', *('/input/modules/' + name for name in selected_names),
                 '-processor', 'x86:LE:64:default', '-cspec', 'windows',
                 '-loader-loadLibraries', 'false']
    else:
        args += ['-process', '*' if 'batch_requests' in request else filename]
    if mode != 'analyze':
        args += ['-noanalysis']
    if mode == 'inspect':
        args += ['-readOnly']
    if mode == 'analyze':
        args += ['-preScript', 'WholeModule.java', 'prepare', request_hash]
    elif mode == 'inspect' and 'batch_requests' in request:
        args += ['-preScript', 'WholeModule.java', 'select', request_hash]
    args += ['-max-cpu', '2', '-scriptPath', '/scripts', '-postScript', 'WholeModule.java',
             mode, request_hash, '-analysisTimeoutPerFile', str(analysis_seconds),
             '-log', '/output/ghidra.log', '-scriptlog', '/output/script.log']
    environment = dict(os.environ)
    environment['LD_PRELOAD'] = '/wxbridge.so'
    argv = (ctypes.c_char_p * (len(args) + 1))(*[value.encode() for value in args], None)
    values = [f'{key}={value}'.encode() for key, value in environment.items()]
    envp = (ctypes.c_char_p * (len(values) + 1))(*values, None)
    libc.syscall.restype = ctypes.c_long
    libc.syscall(322, 509, ctypes.c_void_p(0x10000), argv, envp, 0x1000)
    raise OSError(ctypes.get_errno(), 'fixed whole-module Java launch failed')


if __name__ == '__main__':
    main()
