"""Fixed bounded Ghidra batch invocation, separate from the parked campaign."""
from contextlib import contextmanager
from pathlib import Path
import shutil
import tempfile

from autonomy.batch_plan import parse
from autonomy.records import read_json, regular, require, sha256


@contextmanager
def command(root, toolkit, snapshot, plan, output, cache, bridge, self_check=False, omission=None):
    root = Path(root).resolve(strict=True)
    snapshot = regular(snapshot, 65536)
    plan = regular(plan, 262144)
    bridge = regular(bridge, 1024 * 1024)
    parse(plan.read_text(encoding='ascii'), snapshot.read_bytes())
    require(omission in (None, 'script', 'plan'), 'unknown omission control')
    applications = sorted((Path(toolkit) / 'ghidra/app').glob('ghidra_*_PUBLIC'))
    runtimes = sorted((Path(toolkit) / '_runtime/java').glob('jdk-*'))
    require(len(applications) == len(runtimes) == 1, 'ambiguous installed Ghidra/JDK')
    output, cache = Path(output).resolve(), Path(cache).resolve()
    private = root / 'work/private'
    for directory in (output, cache):
        require(directory.is_relative_to(private), 'analysis state must stay private')
        require(not directory.exists() or not directory.is_symlink(), 'state directory is a symlink')
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        require(directory.stat().st_mode & 0o077 == 0, 'analysis state must be private')
    require(not any(output.iterdir()), 'output must be fresh')
    require(shutil.disk_usage(private).free >= 16 * 1024**3, 'insufficient analysis disk headroom')
    identity = {'snapshot': sha256(snapshot), 'plan': sha256(plan), 'bridge': sha256(bridge),
                'guard': sha256(root / 'autonomy/ghidra_batch_guard.py'),
                'script': sha256(root / 'ghidra_scripts/StartupBatch.java')}
    previous = cache / 'batch-import.json'
    if previous.exists():
        require(read_json(previous) == identity, 'cached analysis identity differs')
        require((cache / 'projects/Recovery.gpr').is_file(), 'cached project is missing')
    else:
        require(not (cache / 'projects/Recovery.gpr').exists(), 'unverified project cannot be reused')
    for name in ('home', 'tmp', 'settings', 'cache', 'projects'):
        (cache / name).mkdir(exist_ok=True, mode=0o700)
    (cache / 'hosts').write_text('127.0.0.1 analysis\n', encoding='utf-8', newline='\n')
    with tempfile.TemporaryDirectory(prefix='ambrosia-batch-') as temporary:
        mounts = Path(temporary)
        (mounts / 'input').mkdir()
        for name in ('sample.exe', 'plan.tsv'):
            (mounts / 'input' / name).touch()
        args = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc',
            '--unshare-uts', '--hostname', 'analysis', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
            '--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib',
            '--ro-bind', '/lib64', '/lib64', '--proc', '/proc', '--dev', '/dev',
            '--tmpfs', '/tmp', '--ro-bind', str(mounts / 'input'), '/input',
            '--ro-bind', str(snapshot), '/input/sample.exe',
            '--bind' if omission == 'plan' else '--ro-bind', str(plan), '/input/plan.tsv',
            '--ro-bind', str(applications[0]), '/ghidra', '--ro-bind', str(runtimes[0]), '/jdk',
            '--ro-bind', str(root / 'autonomy/ghidra_batch_guard.py'), '/guard.py',
            '--ro-bind', str(bridge), '/wxbridge.so',
            '--bind' if omission == 'script' else '--ro-bind', str(root / 'ghidra_scripts'), '/scripts',
            '--bind', str(output), '/output', '--bind', str(cache), '/state', '--clearenv']
        for key, value in {'PATH': '/nonexistent', 'HOME': '/state/home', 'TMPDIR': '/state/tmp',
                           'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'}.items():
            args += ['--setenv', key, value]
        mode = '--self-check' if self_check else ('process' if previous.exists() else 'import')
        args += ['--chdir', '/state', '--', '/usr/bin/python3', '-I', '-S', '-B', '/guard.py',
                 mode, identity['snapshot'], identity['plan']]
        yield args, identity
