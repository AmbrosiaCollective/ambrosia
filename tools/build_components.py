"""Compile bounded manifest-listed native components; never run compiled output."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import shutil
import subprocess
import tempfile
import time
import types

HELPER_SHA256 = '46bcac9a21a5dc4b1c873edec7fb83a5d39ed8ca5af4f0cf8b6b53e1fcba12f2'


def cmake_recipe(units):
    return ('cmake_minimum_required(VERSION 3.24)\n'
            'project(AmbrosiaRecoveredCore LANGUAGES CXX)\n'
            'add_library(ambrosia_recovered_core STATIC ' + ' '.join(units) + ')\n'
            'target_compile_features(ambrosia_recovered_core PUBLIC cxx_std_20)\n'
            'target_include_directories(ambrosia_recovered_core PUBLIC include)\n')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sources(root):
    result = {}
    total = 0
    for path in sorted(root.rglob('*')):
        if path.is_symlink():
            raise ValueError('source symlinks are not admitted')
        if not path.is_file():
            continue
        information = path.stat()
        if information.st_nlink != 1 or not 1 <= information.st_size <= 1024 * 1024:
            raise ValueError('source must be bounded and single-link')
        total += information.st_size
        result[str(path.relative_to(root))] = digest(path)
    if not 1 <= len(result) <= 32 or total > 4 * 1024 * 1024:
        raise ValueError('source tree exceeds compiler-only bounds')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--manifest-sha256', required=True)
    parser.add_argument('--compiler-helper', type=Path, required=True)
    parser.add_argument('--omission-writable-source', action='store_true')
    args = parser.parse_args()
    root = args.source.resolve(strict=True)
    output = args.output.resolve()
    before = sources(root)
    if digest(root / 'provenance.json') != args.manifest_sha256:
        raise ValueError('reviewed source manifest changed')
    manifest = json.loads((root / 'provenance.json').read_text())
    if manifest.get('schema') != 1 or not isinstance(manifest.get('files'), dict):
        raise ValueError('unsupported source manifest')
    if set(before) != set(manifest['files']) | {'provenance.json'}:
        raise ValueError('unlisted compiler input')
    if any(before[name] != expected for name, expected in manifest['files'].items()):
        raise ValueError('source differs from reviewed manifest')
    units = manifest.get('translation_units')
    if (not isinstance(units, list) or not 1 <= len(units) <= 16
            or any(not isinstance(unit, str) or len(unit) > 128
                   or re.fullmatch(r'src/(?:[A-Za-z0-9_]+/)*[A-Za-z0-9_]+\.cpp', unit) is None
                   for unit in units)):
        raise ValueError('translation units exceed the bounded component domain')
    if len(set(units)) != len(units) or set(units) != {name for name in before if name.endswith('.cpp')}:
        raise ValueError('translation units must cover each source exactly once')
    if (root / 'CMakeLists.txt').read_text() != cmake_recipe(units):
        raise ValueError('only the fixed library-only CMake project is admitted')
    if output.exists() or output.is_relative_to(root):
        raise ValueError('preserve evidence and keep output outside source')
    if any('work' not in path.parts or 'private' not in path.parts for path in (root, output)):
        raise ValueError('recovered source and artifacts must stay in private work')
    parent = output.parent
    while not parent.exists():
        parent = parent.parent
    if shutil.disk_usage(parent).free < 16 * 1024**3 + 64 * 1024**2:
        raise ValueError('insufficient reserved filesystem headroom')
    helper_path = args.compiler_helper.resolve(strict=True)
    if digest(helper_path) != HELPER_SHA256:
        raise ValueError('compiler isolation helper changed')
    helper = types.ModuleType('pinned_compiler')
    helper.__file__ = str(helper_path)
    exec(compile(helper_path.read_bytes(), str(helper_path), 'exec'), helper.__dict__)
    output.mkdir(parents=True, mode=0o700)
    tool_paths = ('/usr/bin/g++', '/usr/bin/cmake', '/usr/bin/gmake', '/usr/bin/ar', '/usr/bin/ranlib')
    tool_pins = {name: digest(Path(name)) for name in tool_paths}
    checks = '''import json
import os
import resource
import socket
import sys
from pathlib import Path
checks = {}
for path in ('/home', '/root', '/run', '/etc', '/host', '/dev/dri', '/dev/nvidia0'):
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
    probe = Path('/src/CMakeLists.txt').open('ab')
except OSError as error:
    checks['source_read_only'] = error.errno == 30
else:
    probe.close()
    checks['source_read_only'] = False
checks['address_space'] = resource.getrlimit(resource.RLIMIT_AS) == (2*1024**3, 2*1024**3)
checks['cpu'] = resource.getrlimit(resource.RLIMIT_CPU) == (45, 50)
checks['file_size'] = resource.getrlimit(resource.RLIMIT_FSIZE) == (64*1024**2, 64*1024**2)
checks['descriptors'] = resource.getrlimit(resource.RLIMIT_NOFILE) == (128, 128)
source_inodes = {(path.stat().st_dev, path.stat().st_ino)
                 for path in Path('/src').rglob('*') if path.is_file()}
scratch_inodes = {(path.stat().st_dev, path.stat().st_ino)
                  for path in Path('/work').rglob('*') if path.is_file()}
checks['no_scratch_alias'] = not source_inodes.intersection(scratch_inodes)
print(json.dumps(checks, sort_keys=True), flush=True)
if not all(checks.values()):
    raise SystemExit(1)
if len(sys.argv) > 1:
    os.execv(sys.argv[1], sys.argv[1:])
'''
    results = []
    status = 1
    artifact_hash = None
    artifact_bytes = 0
    with tempfile.TemporaryDirectory(prefix='ambrosia-recovered-core-') as temporary:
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
                '--bind' if args.omission_writable_source else '--ro-bind', str(root), '/src',
                '--bind', str(scratch), '/work', '--clearenv', '--setenv', 'PATH', '/usr/bin',
                '--setenv', 'HOME', '/work/home', '--setenv', 'TMPDIR', '/work/tmp',
                '--setenv', 'LANG', 'C.UTF-8', '--seccomp', str(seccomp.fileno()), '--chdir', '/work', '--']
            commands = [('guard', [])]
            for unit in units:
                commands.append(('syntax:' + unit, ['/usr/bin/g++', '-std=c++20', '-Wall', '-Wextra',
                    '-Werror', '-Wpedantic', '-fsyntax-only', '-I/src/include', '/src/' + unit]))
            commands.extend([
                ('configure', ['/usr/bin/cmake', '-S', '/src', '-B', '/work/build',
                               '-DCMAKE_CXX_COMPILER=/usr/bin/g++',
                               '-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY', '-DCMAKE_BUILD_TYPE=Release']),
                ('build', ['/usr/bin/cmake', '--build', '/work/build', '--parallel', '1'])])
            for index, (name, command) in enumerate(commands):
                seccomp.seek(0)
                with (output / f'command-{index}.log').open('xb') as log:
                    started = time.monotonic()
                    checked_command = ['/usr/bin/python3', '-I', '-S', '-B', '-c', checks, *command]
                    process = subprocess.Popen(base + checked_command, stdin=subprocess.DEVNULL,
                        stdout=log, stderr=subprocess.STDOUT, env={'PATH': '/usr/bin'},
                        close_fds=True, pass_fds=(seccomp.fileno(),),
                        start_new_session=True, preexec_fn=helper.limits)
                    try:
                        status = process.wait(timeout=60)
                    except subprocess.TimeoutExpired:
                        os.killpg(process.pid, signal.SIGKILL)
                        process.wait()
                        status = 124
                    results.append({'step': name, 'returncode': status,
                                    'wall_seconds': round(time.monotonic() - started, 3)})
                if status != 0:
                    break
            after = sources(root)
            tools_unchanged = tool_pins == {name: digest(Path(name)) for name in tool_paths}
            if status == 0 and before == after and tools_unchanged:
                artifact = scratch / 'build/libambrosia_recovered_core.a'
                artifact_bytes = artifact.stat().st_size
                if artifact.is_symlink() or not 8 <= artifact_bytes <= 1024 * 1024:
                    raise ValueError('invalid compiler-only archive')
                data = artifact.read_bytes()
                if not data.startswith(b'!<arch>\n'):
                    raise ValueError('archive signature missing')
                destination = output / artifact.name
                destination.write_bytes(data)
                artifact_hash = digest(destination)
            elif status == 0:
                status = 1
    record = {'results': results, 'source_sha256': before, 'inputs_unchanged': before == after,
              'manifest_sha256': args.manifest_sha256, 'artifact_sha256': artifact_hash,
              'artifact_bytes': artifact_bytes, 'outputs_executed': False,
              'game_input_exposed': False, 'compiler_helper_sha256': HELPER_SHA256,
              'tool_sha256': tool_pins, 'tools_unchanged': tools_unchanged,
              'translation_units': units, 'guards_in_command_namespace': True}
    (output / 'build.json').write_text(json.dumps(record, indent=2) + '\n', encoding='utf-8', newline='\n')
    print(json.dumps({'returncode': status, 'steps': len(results), 'outputs_executed': False,
                      'artifact_bytes': artifact_bytes}))
    return status


if __name__ == '__main__':
    raise SystemExit(main())
