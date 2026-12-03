"""Verify a frozen native reference and measure historical evidence without execution."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path


def digest(path):
    hasher = hashlib.sha256()
    with path.open('rb') as stream:
        while chunk := stream.read(1024 * 1024):
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_snapshot(root):
    root = Path(root)
    manifest = json.loads((root / 'manifest.json').read_text())
    total = 0
    for relative, expected in manifest['files'].items():
        path = root / relative
        if Path(relative).is_absolute() or '..' in Path(relative).parts or path.is_symlink():
            raise ValueError('unsafe snapshot member')
        if not path.is_file() or path.stat().st_size != expected['bytes'] or digest(path) != expected['sha256']:
            raise ValueError('snapshot identity mismatch: ' + relative)
        total += expected['bytes']
    if total != manifest['bytes']:
        raise ValueError('snapshot byte accounting mismatch')
    build = json.loads((root / 'receipts/build.json').read_text())
    if not build['inputs_unchanged'] or build['outputs_executed']:
        raise ValueError('compiler provenance failed')
    for name, expected in build['source_sha256'].items():
        if digest(root / 'native' / name) != expected:
            raise ValueError('frozen source differs from compiler input')
    for name, expected in build['portable_source_sha256'].items():
        if digest(root / 'portable' / name) != expected:
            raise ValueError('frozen shared header differs from compiler input')
    if digest(root / 'compiler/isolation_native_root_compiler_guard.py') != build['compiler_guard_sha256']:
        raise ValueError('compiler guard identity mismatch')
    for artifact in build['artifacts']:
        path = root / 'artifacts' / artifact['name']
        if path.stat().st_size != artifact['bytes'] or digest(path) != artifact['sha256']:
            raise ValueError('artifact differs from verified compiler output')
    service = json.loads((root / 'receipts/service-review.json').read_text())
    for item in service['files']:
        if digest(root / 'services' / item['file']) != item['sha256']:
            raise ValueError('frozen fixed service identity mismatch')
    return {'commit': manifest['commit'], 'manifest_sha256': digest(root / 'manifest.json'),
            'verified_files': len(manifest['files']), 'verified_bytes': total,
            'compiler_source_files': len(build['source_sha256']),
            'shared_headers': len(build['portable_source_sha256']),
            'fixed_services': len(service['files']), 'artifacts': build['artifacts'],
            'preserved_exceptions': manifest.get('exceptions', [])}


def isolation_line(text, prefix):
    lines = [line for line in text.splitlines() if line.startswith(prefix)]
    if len(lines) != 1:
        raise ValueError('missing or ambiguous isolation receipt')
    value = json.loads(lines[0][len(prefix):])
    if not value['checks'] or not all(value['checks'].values()):
        raise ValueError('failed historical isolation guard')
    return value


def measure_trace(trace, guest_stdout, guest_run, host_stdout, host_run, window_log, milestones, stop):
    if guest_run['returncode'] != 78 or any(guest_run[key] for key in ('timed_out', 'rss_watchdog_exceeded', 'rss_monitor_failed')):
        raise ValueError('reference did not reach its bounded intentional stop')
    if host_run['returncode'] != 0 or any(host_run[key] for key in ('timed_out', 'rss_watchdog_exceeded', 'rss_monitor_failed')):
        raise ValueError('fixed host service did not complete cleanly')
    lines = trace.splitlines()
    if not lines or lines[-1] != stop:
        raise ValueError('reference stop differs')
    ordered = []
    previous = -1
    for label, text in milestones:
        matches = [index for index, line in enumerate(lines) if line == text]
        if not matches or matches[0] <= previous:
            raise ValueError('missing or reordered milestone: ' + label)
        previous = matches[0]
        ordered.append({'event': label, 'line': previous + 1})
    guest_isolation = isolation_line(guest_stdout, 'ISOLATION ')
    host_isolation = isolation_line(host_stdout, 'HOST_GRAPHICS_ISOLATION ')
    operations = []
    for line in host_stdout.splitlines():
        if not line.startswith('{'):
            continue
        value = json.loads(line)
        if 'native_graphics_operation' in value:
            if value['status'] != 0:
                raise ValueError('failed historical host operation')
            operations.append(value)
    window = [json.loads(line) for line in window_log.splitlines()]
    if not any(item.get('presentation_broker_stopped') for item in window):
        raise ValueError('presentation broker has no terminal receipt')
    counts = Counter(lines)
    return {'evidence_kind': 'reverified historical execution; no new reference execution',
            'ordered_milestones': ordered, 'stop': stop, 'guest_exit': 78,
            'guest_wall_seconds': guest_run['wall_seconds'],
            'guest_sampled_peak_rss_bytes': guest_run['observed_peak_process_tree_rss_bytes'],
            'guest_guard_count': len(guest_isolation['checks']),
            'host_guard_count': len(host_isolation['checks']), 'host_exit': host_run['returncode'],
            'guest_thread_creations': counts['TRACE native guest thread created'],
            'guest_thread_entries': counts['TRACE native guest thread entry'],
            'source_file_open_events': counts['TRACE native storage read-only file opened'],
            'source_read_events': counts['TRACE native source bytes read'],
            'queue_frontend_creations': counts['TRACE native real command queue frontend created'],
            'owned_image_creations': counts['TRACE native title-backed committed image created'],
            'host_operation_counts': dict(Counter(str(item['native_graphics_operation']) for item in operations)),
            'host_owned_operations': operations, 'presentation_receipts': window,
            'trace_lines': len(lines), 'runtime_limits': guest_run['limits'],
            'input_responsiveness_verified': False, 'rendered_game_menu_verified': False,
            'rendered_game_frame_verified': False, 'gameplay_verified': False,
            'observability_limits': [
                'File open/read events have no pathname or byte-range attribution in this historical trace.',
                'Global log order does not establish a total order across threads; no thread IDs or full schedule.',
                'No process cleanup/lifetime correctness follows from fail-stop guest exit.',
                'Owned-window creation/show is observed; pixel color and user-input responsiveness are unmeasured.',
                'No draw/present evidence or bound on remaining initialization before the first frame.'
            ]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('snapshot', type=Path)
    parser.add_argument('evidence', type=Path)
    parser.add_argument('scenario', type=Path)
    args = parser.parse_args()
    scenario = json.loads(args.scenario.read_text())
    snapshot = verify_snapshot(args.snapshot)
    if snapshot['commit'] != scenario['commit']:
        raise ValueError('scenario revision differs from frozen reference')
    root = args.evidence
    result = measure_trace((root / 'guest.stderr.log').read_text(),
        (root / 'guest.stdout.log').read_text(), json.loads((root / 'guest.run.json').read_text()),
        (root / 'host.stdout.log').read_text(), json.loads((root / 'host.run.json').read_text()),
        (root / 'window.log').read_text(), scenario['milestones'], scenario['stop'])
    result['snapshot'] = snapshot
    result['scenario'] = scenario
    result['evidence_hashes'] = {path.name: digest(path) for path in sorted(root.iterdir()) if path.is_file()}
    result['new_target_code_executed'] = False
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
