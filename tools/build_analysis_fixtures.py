"""Compile/link only four authored PE fixture sources; never execute outputs."""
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


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--compiler-helper', type=Path, required=True)
    parser.add_argument('--omission-writable-source', action='store_true')
    args = parser.parse_args()
    source = args.source.resolve(strict=True)
    names = ('engine.cpp', 'support.cpp', 'engine.def', 'support.def')
    if set(path.name for path in source.iterdir()) != set(names):
        raise ValueError('fixture source must contain exactly four fixed files')
    for name in names:
        path = source / name
        info = path.lstat()
        if path.is_symlink() or not path.is_file() or info.st_nlink != 1 or not 1 <= info.st_size <= 65536:
            raise ValueError('fixture source is not a bounded single-link file')
    before = {name: sha256(source / name) for name in names}
    helper_path = args.compiler_helper.resolve(strict=True)
    expected_helper = '46bcac9a21a5dc4b1c873edec7fb83a5d39ed8ca5af4f0cf8b6b53e1fcba12f2'
    if sha256(helper_path) != expected_helper:
        raise ValueError('original compiler helper identity differs')
    helper = types.ModuleType('reviewed_compiler_profile')
    helper.__file__ = str(helper_path)
    exec(compile(helper_path.read_bytes(), str(helper_path), 'exec'), helper.__dict__)
    output = args.output.resolve()
    if output.exists():
        raise ValueError('preserve prior fixture build')
    output.mkdir(parents=True, mode=0o700)
    guard = '''import errno
import hashlib
import json
import os
from pathlib import Path
import socket
checks = {name: not Path(name).exists() for name in ('/home', '/root', '/run', '/etc', '/host', '/dev/dri')}
checks['private_pid'] = os.getpid() <= 4
checks['clean_environment'] = set(os.environ) <= {'PATH','HOME','TMPDIR','LANG','LC_CTYPE','PWD'}
try:
    connection = socket.socket()
except PermissionError:
    checks['network_denied'] = True
else:
    connection.close()
    checks['network_denied'] = False
try:
    stream = Path('/src/engine.cpp').open('ab')
except OSError as error:
    checks['source_read_only'] = error.errno == errno.EROFS
else:
    stream.close()
    checks['source_read_only'] = False
expected = EXPECTED
checks['source_hashes'] = all(hashlib.sha256((Path('/src') / name).read_bytes()).hexdigest() == value for name,value in expected.items())
print(json.dumps(checks), flush=True)
raise SystemExit(0 if all(checks.values()) else 1)
'''.replace('EXPECTED', repr(before))
    common = ['/usr/bin/clang-18', '--target=x86_64-pc-windows-msvc', '-std=c++20',
              '-O1', '-g0', '-Wall', '-Wextra', '-Werror', '-ffreestanding',
              '-fno-stack-protector', '-fno-builtin', '-fno-rtti', '-fno-autolink',
              '-fexceptions', '-fcxx-exceptions']
    commands = [['/usr/bin/python3', '-I', '-S', '-B', '-c', guard]]
    for name in ('engine.cpp', 'support.cpp'):
        commands.append(common + ['-fsyntax-only', '/src/' + name])
    for name in ('engine', 'support'):
        commands.append(common + ['-c', '/src/' + name + '.cpp', '-o', '/work/' + name + '.obj'])
    commands += [
        ['/usr/bin/ld', '-mi386pep', '--dll', '--no-insert-timestamp', '--dynamicbase', '--nxcompat',
         '--entry', 'FixtureSupportEntry', '--image-base', '0x180000000',
         '--out-implib', '/work/support.a', '-o', '/work/fixture_support.dll',
         '/work/support.obj', '/src/support.def'],
        ['/usr/bin/ld', '-mi386pep', '--no-insert-timestamp', '--dynamicbase', '--nxcompat',
         '--subsystem', 'console', '--entry', 'FixtureEntry', '--image-base', '0x140000000',
         '-o', '/work/fixture_engine.exe', '/work/engine.obj', '/work/support.a', '/src/engine.def']]
    results = []
    artifacts = []
    with tempfile.TemporaryDirectory(prefix='ambrosia-pe-fixture-') as temporary:
        scratch = Path(temporary)
        (scratch / 'home').mkdir()
        (scratch / 'tmp').mkdir()
        helper.filter_file(scratch / 'filter.bpf')
        with (scratch / 'filter.bpf').open('rb') as seccomp:
            base = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
                    '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
                    '--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib', '--ro-bind', '/lib64', '/lib64',
                    '--symlink', 'usr/bin', '/bin', '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
                    '--bind' if args.omission_writable_source else '--ro-bind', str(source), '/src',
                    '--bind', str(scratch), '/work', '--clearenv', '--setenv', 'PATH', '/usr/bin',
                    '--setenv', 'HOME', '/work/home', '--setenv', 'TMPDIR', '/work/tmp',
                    '--setenv', 'LANG', 'C.UTF-8', '--seccomp', str(seccomp.fileno()), '--chdir', '/work', '--']
            for index, command in enumerate(commands):
                seccomp.seek(0)
                start = time.monotonic()
                with (output / f'command-{index}.log').open('xb') as log:
                    process = subprocess.Popen(base + command, stdin=subprocess.DEVNULL, stdout=log,
                        stderr=subprocess.STDOUT, env={'PATH': '/usr/bin'}, close_fds=True,
                        pass_fds=(seccomp.fileno(),), start_new_session=True, preexec_fn=helper.limits)
                    try:
                        code = process.wait(timeout=60)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait()
                        code = 124
                results.append({'command': command, 'returncode': code,
                                'wall_seconds': round(time.monotonic() - start, 3)})
                if code != 0:
                    break
        after = {name: sha256(source / name) for name in names}
        if len(results) == len(commands) and all(row['returncode'] == 0 for row in results) and before == after:
            for name in ('fixture_engine.exe', 'fixture_support.dll'):
                data = (scratch / name).read_bytes()
                if not data.startswith(b'MZ') or len(data) > 1024 * 1024:
                    raise ValueError('unexpected PE fixture artifact')
                (output / name).write_bytes(data)
                artifacts.append({'name': name, 'bytes': len(data), 'sha256': sha256(output / name)})
    receipt = {'source_sha256': before, 'inputs_unchanged': before == after, 'results': results,
               'artifacts': artifacts, 'outputs_executed': False, 'game_inputs_exposed': False,
               'compiler_helper_sha256': expected_helper,
               'compiler_sha256': sha256(Path('/usr/bin/clang-18')),
               'linker_sha256': sha256(Path('/usr/bin/ld'))}
    (output / 'build.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps({'artifacts': len(artifacts), 'outputs_executed': False}))
    return 0 if len(artifacts) == 2 else 1


if __name__ == '__main__':
    raise SystemExit(main())
