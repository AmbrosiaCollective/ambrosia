"""Private persistent Ghidra cache, fixed single-target analysis command."""
from contextlib import contextmanager
from pathlib import Path
import tempfile

from autonomy.records import require, regular, read_json, sha256


@contextmanager
def command(root, toolkit, image, output, cache, rva, size, self_check=False, omission=False, bridge=None,
            exec_check=False, large_files=False, raw_base=None):
    toolkit = Path(toolkit)
    applications = sorted((toolkit / 'ghidra/app').glob('ghidra_*_PUBLIC'))
    runtimes = sorted((toolkit / '_runtime/java').glob('jdk-*'))
    require(len(applications) == len(runtimes) == 1, 'ambiguous installed Ghidra/JDK')
    image = regular(image, 256 * 1024 * 1024)
    require(bridge is not None, 'validated interpreter W^X adapter is required')
    bridge = regular(bridge, 1024 * 1024)
    output = Path(output).resolve()
    cache = Path(cache).resolve()
    for directory in (output, cache):
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        require(not directory.is_symlink() and directory.stat().st_mode & 0o077 == 0,
                'analysis output/cache must be private')
    for name in ('home', 'tmp', 'settings', 'cache', 'projects'):
        (cache / name).mkdir(exist_ok=True, mode=0o700)
    (cache / 'hosts').write_text('127.0.0.1 analysis\n', encoding='utf-8', newline='\n')
    with tempfile.TemporaryDirectory(prefix='ambrosia-ghidra-mount-') as temporary:
        mounts = Path(temporary)
        (mounts / 'input').mkdir()
        (mounts / 'input/sample.exe').touch()
        args = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc',
            '--unshare-uts', '--hostname', 'analysis', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
            '--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib',
            '--ro-bind', '/lib64', '/lib64', '--proc', '/proc', '--dev', '/dev',
            '--tmpfs', '/tmp', '--ro-bind', str(mounts / 'input'), '/input',
            '--ro-bind', str(image), '/input/sample.exe',
            '--ro-bind', str(applications[0]), '/ghidra',
            '--ro-bind', str(runtimes[0]), '/jdk',
            '--ro-bind', str(Path(root) / 'autonomy' / ('ghidra_large_guard.py' if large_files else 'ghidra_guard.py')), '/guard.py',
            '--ro-bind', str(bridge), '/wxbridge.so',
            '--bind' if omission else '--ro-bind', str(Path(root) / 'ghidra_scripts'), '/scripts',
            '--bind', str(output), '/output', '--bind', str(cache), '/state', '--clearenv']
        for key, value in {'PATH': '/nonexistent', 'HOME': '/state/home', 'TMPDIR': '/state/tmp',
                           'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'}.items():
            args += ['--setenv', key, value]
        args += ['--chdir', '/state', '--', '/usr/bin/python3', '-I', '-S', '-B', '/guard.py']
        existing = cache / 'import.json'
        if existing.exists():
            identity = read_json(existing)
            require(identity == {'input_sha256': sha256(image)}, 'cached project belongs to another input')
            require((cache / 'projects/Recovery.gpr').is_file(), 'cached Ghidra project is missing')
        if self_check:
            args += ['--self-check']
        elif exec_check:
            args += ['--exec-check']
        else:
            args += [str(rva), str(size), 'process' if existing.exists() else 'import']
            if raw_base is not None:
                require(large_files and type(raw_base) is int and 0 <= raw_base <= 2**64 - size,
                        'invalid bounded raw target base')
                args.append(str(raw_base))
        yield args
