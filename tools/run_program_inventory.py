"""Export retained Ghidra state read-only using the unchanged 41-guard service."""
import argparse
import json
from pathlib import Path
import re
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from autonomy.focused import verified_origin
from autonomy.inventory_origin import read_inventory_origin
from autonomy.records import atomic_json, read_json, regular, require, sha256
from autonomy.setup import pins
from autonomy.whole_module import command, module_records, persistent_tree, run_process


def project_files(tree):
    return {name: identity for name, identity in tree.items() if name.startswith('projects/')}


def verify_exports(exports, records, request_digest):
    require({path.name for path in exports.iterdir() if path.is_dir()} == {item['name'] for item in records},
            'inventory module coverage differs')
    results = []
    total_bytes = 0
    for module in records:
        directory = exports / module['name']
        report = read_json(directory / 'report.json', 8 * 1024**2)
        require(report['schema'] == 1 and report['module'] == module['name'] and
                report['input_sha256'] == module['sha256'] and report['request_sha256'] == request_digest,
                'inventory module identity differs')
        require(report['database_inventory_complete'] and report['no_wx_maps'] and
                not report['target_code_executed'] and not report['full_autoanalysis_run'] and
                report['database_annotations_semantics_verified'] is False, 'inventory report flags differ')
        names = report['shards']
        require(len(names) <= 192 and len(set(names)) == len(names), 'inventory shard list invalid')
        require({path.name for path in directory.iterdir()} == set(names) | {'report.json'},
                'unrecorded inventory artifact')
        rows = 0
        size = 0
        for name in names:
            require(re.fullmatch(r'records-\d{3}\.jsonl', name), 'unsafe inventory shard name')
            path = regular(directory / name, 4 * 1024**2)
            raw = path.read_bytes()
            rows += raw.count(b'\n')
            size += len(raw)
        require(rows == report['rows'] == sum(report['record_counts'].values()) and
                size == report['record_bytes'], 'inventory row/byte accounting differs')
        require(size <= 768 * 1024**2, 'module inventory exceeds return bound')
        total_bytes += size
        results.append(report)
    require(total_bytes <= 1024 * 1024**2, 'whole inventory return exceeds bound')
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('project', 'toolkit', 'bundle', 'origin', 'toolchain', 'bridge', 'scratch', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--mode', choices=('self-check', 'inspect'), default='inspect')
    parser.add_argument('--omission', choices=('script', 'request'))
    parser.add_argument('--historical-sources', type=Path)
    parser.add_argument('--available-only', action='store_true')
    args = parser.parse_args()
    project = args.project.resolve(strict=True)
    scratch = args.scratch.resolve(strict=True)
    output = args.output.resolve()
    require(scratch.is_dir() and scratch.stat().st_mode & 0o077 == 0 and
            output.is_relative_to(scratch) and output != scratch and not output.exists(),
            'fresh private scratch output required')
    require(shutil.disk_usage(scratch).free >= 16 * 1024**3, 'inventory free-space floor not met')
    bundle_path = regular(args.bundle, 4 * 1024**2)
    bundle_digest = sha256(bundle_path)
    bundle = read_json(bundle_path, 4 * 1024**2)
    records = module_records(bundle)
    require(not args.omission or bundle['purpose'] == 'authored_qualification', 'omissions require authored inputs')
    saved, core, origin_generation, lineage = read_inventory_origin(
        project, args.origin.resolve(strict=True), args.historical_sources)
    portable = [{key: item[key] for key in ('name', 'bytes', 'sha256', 'image_base', 'sections')} for item in records]
    require(core['modules'] == portable, 'inventory module set differs from saved context')
    unselected = [item['name'] for item in records if item['name'] not in saved['modules']]
    require(args.available_only or not unselected, 'inventory includes unimported programs')
    selected = [item for item in records if item['name'] in saved['modules']]
    require(selected, 'inventory has no imported programs')
    require(all(saved['modules'][item['name']]['input_sha256'] == item['sha256'] for item in selected),
            'imported program ledger input differs')
    for item in records:
        image = regular(item['path'], 256 * 1024**2)
        require(image.stat().st_size == item['bytes'] and sha256(image) == item['sha256'], 'inventory input differs')
    toolchain = regular(args.toolchain, 8 * 1024**2)
    require(sha256(toolchain) == core['toolchain'] and
            pins(args.toolkit, project.parents[1]) == read_json(toolchain, 8 * 1024**2), 'inventory toolkit differs')
    bridge = regular(args.bridge, 1024**2)
    require(sha256(bridge) == core['bridge'], 'inventory interpreter bridge differs')
    guard = project / 'autonomy/ghidra_whole_large_db_guard.py'
    require(sha256(guard) == core['sources']['autonomy/ghidra_whole_large_db_guard.py'], 'reviewed guard differs')
    script = regular(ROOT / 'ghidra_inventory_scripts/WholeModule.java', 64 * 1024)
    source_paths = (Path(__file__).resolve(), script, guard,
                    ROOT / 'autonomy/whole_module.py', ROOT / 'autonomy/focused.py',
                    ROOT / 'autonomy/records.py', ROOT / 'autonomy/processes.py', ROOT / 'autonomy/setup.py',
                    ROOT / 'autonomy/inventory_origin.py')
    for name in ('whole_module.py', 'focused.py', 'records.py', 'processes.py', 'setup.py', 'inventory_origin.py'):
        require(sha256(ROOT / 'autonomy' / name) == sha256(project / 'autonomy' / name),
                'inventory helper differs from reviewed canonical source')
    source_pins = {str(path): sha256(path) for path in source_paths}
    output.mkdir(mode=0o700)
    snapshots = output / 'source-snapshot'
    snapshots.mkdir(mode=0o700)
    for path in source_paths:
        digest = source_pins[str(path)]
        destination = snapshots / (digest + path.suffix)
        if not destination.exists():
            shutil.copyfile(path, destination)
        require(sha256(destination) == digest, 'inventory source snapshot differs')
    for name, identity in lineage['historical_sources'].items():
        destination = snapshots / 'historical' / name
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(identity['path'], destination)
        require(sha256(destination) == identity['sha256'], 'historical source archive copy differs')
    service = output / 'service'
    (service / 'autonomy').mkdir(parents=True, mode=0o700)
    (service / 'ghidra_whole_scripts').mkdir(mode=0o700)
    shutil.copyfile(guard, service / 'autonomy/ghidra_whole_large_db_guard.py')
    shutil.copyfile(script, service / 'ghidra_whole_scripts/WholeModule.java')
    require(sha256(service / 'autonomy/ghidra_whole_large_db_guard.py') == sha256(guard) and
            sha256(service / 'ghidra_whole_scripts/WholeModule.java') == sha256(script), 'inventory service copy differs')
    generation = output / 'state'
    generation.mkdir(mode=0o700)
    shutil.copytree(origin_generation / 'projects', generation / 'projects')
    for name in ('settings', 'cache', 'home', 'tmp'):
        (generation / name).mkdir(mode=0o700)
    (generation / 'hosts').write_text('127.0.0.1 analysis\n')
    expected_project = project_files(saved['saved_tree'])
    require(project_files(persistent_tree(generation)) == expected_project, 'inventory project copy differs')
    exports = output / 'exports'
    exports.mkdir(mode=0o700)
    attempt = output / 'attempt'
    attempt.mkdir(mode=0o700)
    selected_portable = [item for item in portable if item['name'] in saved['modules']]
    requests = {item['name']: {'module': item} for item in selected_portable}
    request = {'schema': 1, 'module': selected_portable[0], 'batch_requests': requests}
    request_path = output / 'request.json'
    atomic_json(request_path, request)
    request_digest = sha256(request_path)
    mode = '--self-check' if args.mode == 'self-check' else 'inspect'
    with command(service, args.toolkit.resolve(strict=True), records, selected[0], request_path,
                 generation, exports, bridge, mode, 60, omission=args.omission, large_db=True) as invocation:
        run = run_process(invocation, attempt, output, 1200, large_db=True)
    require(all(sha256(Path(name)) == digest for name, digest in source_pins.items()) and
            sha256(bundle_path) == bundle_digest and sha256(toolchain) == core['toolchain'] and
            sha256(bridge) == core['bridge'] and sha256(request_path) == request_digest,
            'inventory source/request/tool identity changed')
    require(all(sha256(Path(item['path'])) == item['sha256'] for item in records) and
            pins(args.toolkit, project.parents[1]) == read_json(toolchain, 8 * 1024**2),
            'inventory original inputs/toolkit changed')
    require(persistent_tree(origin_generation) == saved['saved_tree'] and
            project_files(persistent_tree(generation)) == expected_project, 'read-only inventory changed project')
    guards = [json.loads(line)['ghidra_guards'] for line in (attempt / 'service.stdout.log').read_text().splitlines()
              if line.startswith('{"ghidra_guards":')]
    accepted = run['returncode'] == 0 and run['stop_reason'] is None
    if accepted:
        require(len(guards) == 1 and len(guards[0]) == 41 and all(guards[0].values()), 'inventory guards missing')
        reports = [] if args.mode == 'self-check' else verify_exports(exports, selected, request_digest)
        log = exports / 'ghidra.log'
        if log.exists():
            errors = [line for line in log.read_text().splitlines() if re.search(r'\bERROR\b', line) and
                      '(UnixSystemTrustKeyStoreUtil) No readable OS CA certificate bundle' not in line]
            require(not errors, 'inventory Ghidra errors present')
    else:
        reports = []
    artifacts = {path.relative_to(exports).as_posix(): {'bytes': path.stat().st_size, 'sha256': sha256(path)}
                 for path in sorted(exports.rglob('*')) if path.is_file()}
    receipt = {'accepted': accepted, 'mode': args.mode, 'omission': args.omission,
               'origin_lineage': lineage, 'unselected_not_imported': unselected,
               'source_pins': source_pins, 'origin_sha256': sha256(args.origin),
               'module_count': len(reports), 'reports': reports, 'artifacts': artifacts,
               'guard_count': len(guards[0]) if guards else 0,
               'origin_and_project_unchanged': True, 'cold_tooling_cache': True,
               'target_code_executed': False, 'semantic_recovery_complete': False}
    atomic_json(output / 'result.json', receipt)
    print(json.dumps({key: receipt[key] for key in ('accepted', 'module_count', 'guard_count',
                                                  'origin_and_project_unchanged', 'target_code_executed')}))
    return 0 if accepted else 1


if __name__ == '__main__':
    raise SystemExit(main())
