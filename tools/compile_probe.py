"""Compile exactly two reviewed local C++ units; never execute compiled output.

Reuse the original trusted compiler namespace, network filter and resource limits.
Only the fixed source directory and private scratch are visible. The compiler
receives no executable/game inputs. Use with default outer permissions only.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import types


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--compiler-helper', type=Path, required=True)
    parser.add_argument('--omission-writable-source', action='store_true')
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    output = args.output.resolve()
    names = ('recovered.cpp', 'abi_bridge.cpp')
    paths = [source / name for name in names]
    if set(p.name for p in source.iterdir()) != set(names):
        raise ValueError('only the two reviewed source inputs may be mounted')
    for path in paths:
        information = path.lstat()
        if path.is_symlink() or not path.is_file() or information.st_nlink != 1 or not 1 <= information.st_size <= 65536:
            raise ValueError('source must be a bounded single-link regular file')
    before = {p.name: digest(p) for p in paths}
    if output.exists():
        raise ValueError('preserve prior build evidence; use a new directory')
    output.mkdir(parents=True, mode=0o700)
    helper_path = args.compiler_helper.resolve(strict=True)
    if digest(helper_path) != '46bcac9a21a5dc4b1c873edec7fb83a5d39ed8ca5af4f0cf8b6b53e1fcba12f2':
        raise ValueError('reviewed compiler helper identity changed')
    helper = types.ModuleType('trusted_original_compiler')
    helper.__file__ = str(helper_path)
    # Execute the exact pinned source, avoiding an unrelated cached .pyc file.
    exec(compile(helper_path.read_bytes(), str(helper_path), 'exec'), helper.__dict__)
    status = None
    with tempfile.TemporaryDirectory(prefix='ambrosia-decomp-compiler-') as temporary:
        scratch = Path(temporary)
        (scratch / 'home').mkdir()
        (scratch / 'tmp').mkdir()
        helper.filter_file(scratch / 'filter.bpf')
        with (scratch / 'filter.bpf').open('rb') as seccomp:
            base = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc',
                '--unshare-uts', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
                '--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib',
                '--ro-bind', '/lib64', '/lib64', '--symlink', 'usr/bin', '/bin',
                '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
                '--bind' if args.omission_writable_source else '--ro-bind', str(source), '/src',
                '--bind', str(scratch), '/work',
                '--clearenv', '--setenv', 'PATH', '/usr/bin', '--setenv', 'HOME', '/work/home',
                '--setenv', 'TMPDIR', '/work/tmp', '--setenv', 'LANG', 'C.UTF-8',
                '--seccomp', str(seccomp.fileno()), '--chdir', '/work', '--']
            guard = """import json
import os
from pathlib import Path
import socket

checks = {}
for path in ('/home', '/root', '/run', '/etc', '/host'):
    checks[path] = not Path(path).exists()
checks['private_pid'] = os.getpid() <= 4
allowed_environment = {'PATH', 'HOME', 'TMPDIR', 'LANG', 'LC_CTYPE', 'PWD'}
checks['clean_environment'] = (set(os.environ) <= allowed_environment
                               and os.environ.get('PWD') == '/work')
try:
    connection = socket.socket()
except PermissionError:
    checks['network_denied'] = True
else:
    connection.close()
    checks['network_denied'] = False
try:
    probe = Path('/src/recovered.cpp').open('ab')
except OSError as error:
    checks['source_read_only'] = error.errno == 30
else:
    probe.close()
    checks['source_read_only'] = False
print(json.dumps(checks))
raise SystemExit(0 if all(checks.values()) else 1)
"""
            commands = [['/usr/bin/python3', '-I', '-S', '-B', '-c', guard],
                ['/usr/bin/g++', '-std=c++20', '-O2', '-g0', '-Wall', '-Wextra', '-Werror',
                 '-Wpedantic', '-fPIC', '-shared', '-Wl,-z,noexecstack',
                 '/src/recovered.cpp', '/src/abi_bridge.cpp', '-o', '/work/probe.so']]
            results = []
            for index, command in enumerate(commands):
                seccomp.seek(0)
                with (output / f'command-{index}.log').open('wb') as log:
                    start = time.monotonic()
                    process = subprocess.Popen(base + command, stdin=subprocess.DEVNULL,
                        stdout=log, stderr=subprocess.STDOUT, env={'PATH': '/usr/bin'},
                        close_fds=True, pass_fds=(seccomp.fileno(),),
                        start_new_session=True, preexec_fn=helper.limits)
                    try:
                        status = process.wait(timeout=60)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait()
                        status = 124
                    results.append({'step': 'guard' if index == 0 else 'compiler',
                                    'returncode': status,
                                    'wall_seconds': round(time.monotonic() - start, 3)})
                if status != 0:
                    break
            after = {p.name: digest(p) for p in paths}
            if status == 0 and after == before:
                artifact = scratch / 'probe.so'
                data = artifact.read_bytes()
                if not data.startswith(b'\x7fELF') or len(data) > 1024 * 1024:
                    raise ValueError('invalid or oversized compiler output')
                (output / 'probe.so').write_bytes(data)
                artifact_hash = digest(output / 'probe.so')
            else:
                status = status or 1
                artifact_hash = None
    record = {'results': results, 'source_sha256': before, 'inputs_unchanged': before == after,
              'artifact_sha256': artifact_hash, 'compiler_helper_sha256': digest(helper_path),
              'outputs_executed': False, 'game_input_exposed': False}
    (output / 'build.json').write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8', newline='\n')
    print(json.dumps({'returncode': status, 'outputs_executed': False}))
    return status


if __name__ == '__main__':
    raise SystemExit(main())
