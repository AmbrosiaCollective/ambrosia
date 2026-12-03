"""Fixed data-only inventory join under the unchanged 14-check census profile."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from autonomy.records import read_json, regular, require, sha256
from autonomy.whole_module import module_records


def add_files(root, names):
    result = {}
    for name in names:
        relative = Path(name)
        require(not relative.is_absolute() and '..' not in relative.parts, 'unsafe join input path')
        path = regular(root / relative, 8 * 1024**2)
        require(path.is_relative_to(root) and path.stat().st_nlink == 1, 'join input alias or escape')
        result[name] = {'bytes': path.stat().st_size, 'sha256': sha256(path)}
    return result


def database_view(path):
    result = read_json(path / 'result.json', 8 * 1024**2)
    require(result['accepted'] and result['origin_and_project_unchanged'] and not result['target_code_executed']
            and result['guard_count'] == 41, 'unqualified database view')
    modules = {report['module']: report for report in result['reports']}
    files = {name: identity for name, identity in result['artifacts'].items() if name.split('/')[0] in modules}
    actual = add_files(path / 'exports', files)
    require(actual == files, 'database view artifact hashes differ')
    return modules, files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('project', 'bundle', 'regions', 'metadata', 'database', 'proofs', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--snapshot-manifest', type=Path)
    parser.add_argument('--omission-writable-metadata', action='store_true')
    args = parser.parse_args()
    bundle = read_json(args.bundle, 4 * 1024**2)
    records = module_records(bundle)
    require(not args.omission_writable_metadata or bundle['purpose'] == 'authored_qualification',
            'join omission requires authored inputs')
    require(args.baseline is not None or bundle['purpose'] == 'authored_qualification', 'real inventory requires baseline')
    output = args.output.resolve()
    require(not output.exists(), 'join evidence must be fresh')
    require(shutil.disk_usage(output.parent).free >= 16 * 1024**3, 'join disk headroom insufficient')
    output.mkdir(mode=0o700)
    roots = {'regions': args.regions.resolve(strict=True), 'metadata': args.metadata.resolve(strict=True),
             'database': args.database.resolve(strict=True) / 'exports'}
    datasets = {}
    for role in ('regions', 'metadata'):
        completion = read_json(roots[role] / 'completion.json', 4 * 1024**2)
        require(completion['accounting_complete'] and not completion['target_executed'], 'unqualified structural inventory')
        require({item['module'] for item in completion['modules']} == {item['name'] for item in records},
                'structural inventory module set differs')
        folder = 'regions' if role == 'regions' else 'graph'
        names = []
        for item in records:
            module = item['name']
            summary_name = module + '/' + folder + '/summary.json'
            summary = read_json(roots[role] / summary_name)
            require(summary['input_sha256'] == item['sha256'], 'structural inventory image differs')
            names.append(summary_name)
            names.extend(module + '/' + folder + '/' + name for name in summary['shards'])
        datasets[role] = {'files': add_files(roots[role], names),
                          'workspace_path': 'work/private/phase2-016/' + roots[role].name}
    current_modules, current_files = database_view(args.database.resolve(strict=True))
    datasets['database'] = {'files': current_files, 'workspace_path': 'work/private/phase2-016/' + args.database.name + '/exports'}
    archived_modules = {}
    if args.archive:
        archive = args.archive.resolve(strict=True)
        archived_modules, archived_files = database_view(archive)
        roots['archive'] = archive / 'exports'
        datasets['archive'] = {'files': archived_files, 'workspace_path': 'work/private/phase2-016/' + archive.name + '/exports'}
    if args.baseline:
        baseline = args.baseline.resolve(strict=True)
        record = read_json(baseline / 'manifest.json', 4 * 1024**2)
        roots['baseline'] = baseline
        datasets['baseline'] = {'files': add_files(baseline, record['artifacts']),
                                'workspace_path': 'work/private/phase2-013/final-census/census'}
        require(datasets['baseline']['files'] == record['artifacts'], 'baseline artifacts differ')
    expected_snapshots = {}
    if bundle['purpose'] == 'phase0_inputs':
        require(args.snapshot_manifest is not None, 'real join requires census snapshot provenance')
        snapshot_digest = sha256(args.snapshot_manifest)
        require(snapshot_digest == record['metadata_sha256'], 'census snapshot manifest identity differs')
        snapshots = read_json(args.snapshot_manifest, 4 * 1024**2)
        expected_snapshots = {item['name']: item for item in snapshots['modules']}
    modules = []
    for item in records:
        name = item['name']
        require(name in current_modules, 'current database module absent')
        module = {'name': name, 'input_sha256': item['sha256'], 'input_bytes': item['bytes'],
                  'database_role': 'archive' if name in archived_modules else 'database',
                  'baseline': bool(args.baseline)}
        if expected_snapshots:
            old = expected_snapshots[name]
            require(old['input']['sha256'] == item['sha256'], 'baseline snapshot image differs')
            evidence = old['snapshot_evidence']
            baseline_summary = read_json(args.baseline / name / 'summary.json')
            module['baseline_expected_coverage'] = {
                'functions': baseline_summary['ghidra']['records'],
                'instructions': evidence['coverage']['instructions'],
                'defined_data_items': evidence['coverage']['defined_data_items']}
            if module['database_role'] == 'archive':
                expected_origin = args.project / evidence['attempt'] / 'saved-generation.json'
                require(expected_origin.resolve().is_relative_to(args.project.resolve() / 'work/private'),
                        'baseline origin escapes private project')
                archive_receipt = read_json(args.archive / 'result.json', 8 * 1024**2)
                require(archive_receipt['origin_sha256'] == sha256(expected_origin),
                        'archive view is not the census-pinned analysis generation')
        modules.append(module)
    proofs = read_json(args.proofs, 4 * 1024**2)
    manifest = {'schema': 1, 'purpose': bundle['purpose'], 'modules': modules, 'datasets': datasets,
                'proven_bodies': proofs['proven_bodies'], 'static_contracts': proofs.get('static_contracts', {})}
    manifest_path = output / 'input-manifest.json'
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
    manifest_digest = sha256(manifest_path)
    driver_digest = sha256(Path(__file__))
    source_names = ('inventory_join.py', 'phase2_census.py', 'pe_inventory.py', 'pe_startup.py', 'llvm_decode.py')
    source_pins = {name: sha256(ROOT / 'tools' / name) for name in source_names}
    bootstrap = args.project.resolve(strict=True) / 'tools/isolation_input_inventory_bootstrap.py'
    bootstrap_hash = sha256(bootstrap)
    require(bootstrap_hash == '1e43fdbc4dd3cc1603938f9f24095154836f1ab0477569e45749aa336ba6599d',
            'original census isolation bootstrap changed')
    require(bootstrap_hash == sha256(ROOT / 'tools/isolation_input_inventory_bootstrap.py'), 'reviewed census bootstrap differs')
    snapshots = output / 'source-snapshot'
    snapshots.mkdir(mode=0o700)
    for path in (Path(__file__), bootstrap, *(ROOT / 'tools' / name for name in source_names)):
        digest = sha256(path)
        destination = snapshots / (digest + path.suffix)
        if not destination.exists():
            shutil.copyfile(path, destination)
        require(sha256(destination) == digest, 'join source snapshot differs')
    with tempfile.TemporaryDirectory(prefix='ambrosia-inventory-join-') as temporary:
        temporary = Path(temporary)
        mounts = temporary / 'mounts'
        work = temporary / 'work'
        review = temporary / 'review'
        mounts.mkdir()
        (work / 'home').mkdir(parents=True)
        (work / 'tmp').mkdir()
        review.mkdir()
        for role in roots:
            (mounts / role).mkdir()
        (mounts / 'manifest.json').touch()
        for name in source_names:
            shutil.copyfile(ROOT / 'tools' / name, review / name)
            require(sha256(review / name) == source_pins[name], 'join source copy differs')
        command = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
                   '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
                   '--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib', '--ro-bind', '/lib64', '/lib64',
                   '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--ro-bind', str(mounts), '/src',
                   '--ro-bind', str(review), '/review', '--ro-bind', str(bootstrap), '/bootstrap.py',
                   '--bind', str(work), '/work', '--ro-bind', str(manifest_path), '/src/manifest.json']
        for role, root in roots.items():
            command += ['--bind' if args.omission_writable_metadata and role == 'metadata' else '--ro-bind',
                        str(root), '/src/' + role]
        command += ['--clearenv']
        for name, value in {'PATH': '/usr/bin', 'HOME': '/work/home', 'TMPDIR': '/work/tmp',
                            'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8', 'PYTHONHASHSEED': '0'}.items():
            command += ['--setenv', name, value]
        command += ['--chdir', '/src', '--', '/usr/bin/python3', '-I', '-S', '-B', '/bootstrap.py',
                    '/review/inventory_join.py', '/src/manifest.json', '/work/inventory']
        start = time.monotonic()
        stopped = None
        with (output / 'stdout.log').open('xb') as stdout, (output / 'stderr.log').open('xb') as stderr:
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                       env={'PATH': '/usr/bin'}, close_fds=True, start_new_session=True)
            while process.poll() is None:
                if time.monotonic() - start > 660:
                    stopped = 'wall_limit'
                elif sum(path.stat().st_size for path in work.rglob('*') if path.is_file()) > 256 * 1024**2:
                    stopped = 'sampled_output_limit'
                if stopped:
                    os.killpg(process.pid, signal.SIGKILL)
                    break
                time.sleep(0.1)
            code = process.wait()
        unchanged = (sha256(Path(__file__)) == driver_digest and sha256(manifest_path) == manifest_digest and
                     sha256(bootstrap) == bootstrap_hash and all(
                         sha256(ROOT / 'tools' / name) == digest for name, digest in source_pins.items()))
        for role, dataset in datasets.items():
            require(add_files(roots[role], dataset['files']) == dataset['files'], 'join input changed')
        accepted = code == 0 and stopped is None and unchanged
        if accepted:
            returned = work / 'inventory'
            artifacts = read_json(returned / 'artifacts.json', 4 * 1024**2)
            for name, identity in artifacts.items():
                path = regular(returned / name, 8 * 1024**2)
                require(path.is_relative_to(returned) and path.stat().st_size == identity['bytes'] and
                        sha256(path) == identity['sha256'], 'joined output artifact differs')
            require(sum(value['bytes'] for value in artifacts.values()) <= 256 * 1024**2, 'joined artifacts exceed bound')
            shutil.copytree(returned, output / 'inventory')
        receipt = {'accepted': accepted, 'returncode': code, 'stop_reason': stopped,
                   'driver_sha256': driver_digest,
                   'wall_seconds': round(time.monotonic() - start, 3), 'source_pins': source_pins,
                   'bootstrap_sha256': bootstrap_hash, 'manifest_sha256': sha256(manifest_path),
                   'target_code_executed': False, 'command': command}
        (output / 'result.json').write_text(json.dumps(receipt, indent=2) + '\n')
        print(json.dumps({key: receipt[key] for key in ('accepted', 'returncode', 'stop_reason', 'wall_seconds')}))
    return 0 if accepted else 1


if __name__ == '__main__':
    raise SystemExit(main())
