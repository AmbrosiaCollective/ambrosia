"""The original strict guest profile with a narrower single-file input mount."""
from contextlib import contextmanager
from pathlib import Path
import tempfile

from autonomy.records import require, regular


@contextmanager
def command(image, review, bootstrap, entry, packages=None, arguments=()):
    image = regular(image, 256 * 1024 * 1024)
    bootstrap = regular(bootstrap, 64 * 1024)
    require(Path(review).is_dir(), 'review root missing')
    require(entry.startswith('/review/'), 'entry must be a reviewed file')
    with tempfile.TemporaryDirectory(prefix='ambrosia-autonomy-strict-') as temporary:
        scratch = Path(temporary)
        for name in ('home', 'tmp', 'input'):
            (scratch / name).mkdir()
        (scratch / 'input' / 'game_scarlett_master.exe').touch()
        args = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc',
            '--unshare-uts', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
            '--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib',
            '--ro-bind', '/lib64', '/lib64', '--proc', '/proc', '--dev', '/dev',
            '--tmpfs', '/tmp', '--ro-bind', str(scratch / 'input'), '/src',
            '--ro-bind', str(image), '/src/game_scarlett_master.exe',
            '--bind', str(scratch / 'home'), '/work/home',
            '--bind', str(scratch / 'tmp'), '/work/tmp',
            '--ro-bind', str(Path(review).resolve()), '/review',
            '--ro-bind', str(bootstrap), '/bootstrap.py', '--clearenv']
        if packages is not None:
            args += ['--ro-bind', str(Path(packages).resolve()), '/packages/capstone']
        for key, value in {'PATH': '/usr/bin', 'HOME': '/work/home', 'TMPDIR': '/work/tmp',
                           'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8',
                           'PYTHONHASHSEED': '0'}.items():
            args += ['--setenv', key, value]
        args += ['--chdir', '/src', '--', '/usr/bin/python3', '-I', '-S', '-B',
                 '/bootstrap.py', entry, *arguments]
        yield args
