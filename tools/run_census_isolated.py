"""Run the fixed static census with inherited data-only inventory isolation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP_SHA256 = '1e43fdbc4dd3cc1603938f9f24095154836f1ab0477569e45749aa336ba6599d'


def sha(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        while block := stream.read(1024 * 1024):
            value.update(block)
    return value.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--omission-metadata', action='store_true')
    args = parser.parse_args()
    manifest = args.manifest.resolve(strict=True)
    output = args.output.resolve()
    if not output.is_relative_to(ROOT / 'work/private') or output.exists():
        raise ValueError('fresh private output required')
    if manifest.is_symlink() or not 0 < manifest.stat().st_size <= 4 * 1024**2:
        raise ValueError('invalid census manifest')
    record = json.loads(manifest.read_text())
    if record.get('schema') != 1 or not 1 <= len(record['modules']) <= 64:
        raise ValueError('invalid module records')
    if args.omission_metadata and record.get('purpose') != 'authored_qualification':
        raise ValueError('omission requires authored fixtures')
    bootstrap = ROOT / 'tools/isolation_input_inventory_bootstrap.py'
    if sha(bootstrap) != BOOTSTRAP_SHA256:
        raise ValueError('reviewed data-only bootstrap changed')
    source_hashes = {name: sha(ROOT / 'tools' / name) for name in
                     ('phase2_census.py', 'pe_inventory.py', 'pe_startup.py', 'llvm_decode.py', 'isolation_input_inventory_bootstrap.py')}
    inputs = {}
    names = set()
    for module in record['modules']:
        name = module['name']
        if not name.isascii() or not name.replace('_', '').replace('-', '').replace('.', '').isalnum() or name.lower() in names:
            raise ValueError('unsafe/duplicate module name')
        names.add(name.lower())
        for key, mount, limit in (('input', name, 256 * 1024**2), ('functions', name + '.functions.tsv', 64 * 1024**2)):
            identity = module[key]
            path = Path(identity['path']).resolve(strict=True)
            if not path.is_file() or path.stat().st_nlink != 1 or not 0 < path.stat().st_size <= limit:
                raise ValueError('unbounded or aliased census input')
            if path.stat().st_size != identity['bytes'] or sha(path) != identity['sha256']:
                raise ValueError('census source identity differs')
            inputs[mount] = path
    input_hashes = {str(path): sha(path) for path in inputs.values()}
    manifest_hash = sha(manifest)
    output.mkdir(parents=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix='ambrosia-census-') as temporary:
        temporary = Path(temporary)
        mounts = temporary / 'mounts'
        work = temporary / 'work'
        mounts.mkdir()
        work.mkdir()
        for name in inputs:
            (mounts / name).touch()
        (mounts / 'manifest.json').touch()
        (work / 'home').mkdir()
        (work / 'tmp').mkdir()
        command = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
                   '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
                   '--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib', '--ro-bind', '/lib64', '/lib64',
                   '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--ro-bind', str(mounts), '/src',
                   '--ro-bind', str(ROOT / 'tools'), '/review', '--ro-bind', str(bootstrap), '/bootstrap.py',
                   '--bind', str(work), '/work']
        for name, path in inputs.items():
            command += ['--ro-bind', str(path), '/src/' + name]
        command += ['--bind' if args.omission_metadata else '--ro-bind', str(manifest), '/src/manifest.json', '--clearenv']
        for key, value in {'PATH': '/usr/bin', 'HOME': '/work/home', 'TMPDIR': '/work/tmp', 'LANG': 'C.UTF-8',
                           'LC_ALL': 'C.UTF-8', 'PYTHONHASHSEED': '0'}.items():
            command += ['--setenv', key, value]
        command += ['--chdir', '/src', '--', '/usr/bin/python3', '-I', '-S', '-B', '/bootstrap.py',
                    '/review/phase2_census.py', '/src/manifest.json', '/work/census']
        started = time.monotonic()
        stopped = None
        with (output / 'stdout.log').open('xb') as stdout, (output / 'stderr.log').open('xb') as stderr:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                       env={'PATH': '/usr/bin'}, close_fds=True, start_new_session=True)
            while process.poll() is None:
                if time.monotonic() - started > 660:
                    stopped = 'wall_limit'
                elif sum(path.stat().st_size for path in work.rglob('*') if path.is_file()) > 256 * 1024**2:
                    stopped = 'sampled_output_limit'
                if stopped:
                    os.killpg(process.pid, signal.SIGKILL)
                    break
                time.sleep(0.1)
            code = process.wait()
        unchanged = (sha(manifest) == manifest_hash
                     and all(sha(Path(name)) == digest for name, digest in input_hashes.items())
                     and all(sha(ROOT / 'tools' / name) == digest for name, digest in source_hashes.items()))
        accepted = code == 0 and stopped is None and unchanged
        if accepted:
            census = work / 'census'
            files = list(census.rglob('*'))
            if any(path.is_symlink() or path.is_file() and path.stat().st_size > 8 * 1024**2 for path in files):
                raise ValueError('unbounded census return artifact')
            if sum(path.stat().st_size for path in files if path.is_file()) > 256 * 1024**2:
                raise ValueError('census return aggregate exceeds bound')
            result = json.loads((census / 'manifest.json').read_text())
            if result['metadata_sha256'] != manifest_hash or result['target_executed']:
                raise ValueError('census receipt mismatch')
            for name, identity in result['artifacts'].items():
                path = census / name
                if not path.resolve().is_relative_to(census) or sha(path) != identity['sha256'] or path.stat().st_size != identity['bytes']:
                    raise ValueError('census artifact mismatch')
            shutil.copytree(census, output / 'census')
        receipt = {'accepted': accepted, 'returncode': code, 'stop_reason': stopped,
                   'wall_seconds': round(time.monotonic() - started, 3), 'source_hashes': source_hashes,
                   'metadata_sha256': manifest_hash, 'inputs_and_sources_unchanged': unchanged,
                   'cpu_soft_hard': [600, 660], 'address_mib': 512, 'file_mib': 8,
                   'output_sampled_limit_mib': 256, 'target_executed': False, 'command': command}
        (output / 'run.json').write_text(json.dumps(receipt, indent=2) + '\n')
        print(json.dumps({key: receipt[key] for key in ('accepted', 'returncode', 'wall_seconds', 'stop_reason')}))
    return 0 if accepted else 1


if __name__ == '__main__':
    raise SystemExit(main())
