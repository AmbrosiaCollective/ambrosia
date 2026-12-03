"""Checkpointed whole-module Ghidra service, separate from historical campaigns."""
from contextlib import contextmanager
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import subprocess
import tempfile
import time

from autonomy.processes import child_limits, exclusive
from autonomy.records import atomic_json, read_json, regular, require, sha256, identifier
from autonomy.setup import pins

SOURCE_FILES = ('autonomy/whole_module.py', 'autonomy/ghidra_whole_guard.py',
                'autonomy/ghidra_whole_large_db_guard.py',
                'autonomy/ghidra_whole_import_guard.py',
                'autonomy/records.py', 'autonomy/processes.py',
                'autonomy/setup.py',
                'tools/run_persistent_analysis.py', 'ghidra_whole_scripts/WholeModule.java')
MINIMUM_FREE = 16 * 1024**3
MAXIMUM_STATE = 32 * 1024**3


def module_records(bundle):
    require(bundle.get('schema') == 1 and bundle.get('purpose') in ('authored_qualification', 'phase0_inputs'),
            'unsupported module bundle')
    records = bundle.get('modules')
    require(isinstance(records, list) and 1 <= len(records) <= 64, 'invalid module count')
    names = set()
    for item in records:
        name = item['name']
        require(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', name),
                'unsafe module name')
        require(name.lower() not in names, 'duplicate case-insensitive module')
        names.add(name.lower())
        require(re.fullmatch('[0-9a-f]{64}', item['sha256']) and type(item['bytes']) is int
                and 0 < item['bytes'] <= 256 * 1024**2, 'invalid bounded module identity')
        require(type(item['image_base']) is int and 0 <= item['image_base'] < 2**64, 'invalid image base')
        require(isinstance(item['sections'], list) and 1 <= len(item['sections']) <= 96, 'invalid sections')
    return records


def digest_object(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def select_records(records, module_name, mode, imported, start=0, count=64):
    require(type(start) is int and type(count) is int and 0 <= start < 64 and 1 <= count <= 64,
            'invalid batch slice')
    if module_name is not None:
        selected = [item for item in records if item['name'] == module_name]
        require(len(selected) == 1, 'module absent from explicit bundle')
    else:
        candidates = [item for item in records if mode != 'import' or item['name'] not in imported]
        selected = candidates[start:start + count]
        require(bool(selected), 'batch has no requested modules')
    for item in selected:
        require(mode in ('--self-check', 'import') or item['name'] in imported, 'module must be imported first')
        require(mode != 'import' or item['name'] not in imported, 'module already imported; reopen it')
    return selected


def persistent_tree(directory):
    result = {}
    for name in ('projects', 'settings', 'cache'):
        root = Path(directory) / name
        if not root.exists():
            continue
        for path in sorted(root.rglob('*')):
            require(not path.is_symlink(), 'symlink in saved project/cache')
            if path.is_file():
                info = path.stat()
                require(info.st_nlink == 1 and info.st_size <= 1024 * 1024**2, 'invalid saved project file')
                result[path.relative_to(directory).as_posix()] = {'bytes': info.st_size, 'sha256': sha256(path)}
    return result


def storage_size(root):
    total = 0
    count = 0
    for path in Path(root).rglob('*'):
        if path.is_file():
            total += path.stat().st_size
            count += 1
            require(count <= 100000, 'state file-count bound exceeded')
    return total


def tree_resources(pid, cpu_samples, proc_root=Path('/proc')):
    """Sample process groups and children created by any of their threads."""
    pending = [pid]
    seen = set()
    resident = 0
    threads = 0
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        require(len(seen) <= 64, 'process-tree bound exceeded')
        process = proc_root / str(current)
        try:
            status = (process / 'status').read_text()
            fields = (process / 'stat').read_text().rpartition(')')[2].split()
            require(len(fields) >= 20, 'invalid process accounting record')
            key = (current, int(fields[19]))
            cpu_samples[key] = max(cpu_samples.get(key, 0), int(fields[11]) + int(fields[12]))
            for line in status.splitlines():
                if line.startswith('VmRSS:'):
                    resident += int(line.split()[1]) * 1024
            for task in (process / 'task').iterdir():
                if not task.name.isdigit():
                    continue
                threads += 1
                require(threads <= 128, 'process-tree thread sampling bound exceeded')
                try:
                    pending.extend(int(value) for value in (task / 'children').read_text().split())
                except (FileNotFoundError, ProcessLookupError):
                    continue
        except (FileNotFoundError, ProcessLookupError):
            continue
    return resident, len(seen)


def profile_bounds(large_db=False, long_import=False):
    require(type(large_db) is bool and type(long_import) is bool, 'invalid resource profile')
    require(not (large_db and long_import), 'resource profiles cannot be combined')
    if long_import:
        return {'name': 'long_import', 'guard': 'ghidra_whole_import_guard.py',
                'maximum_wall': 5400, 'file_mib': 1024, 'cpu_soft': 3600, 'cpu_hard': 3660}
    return {'name': 'large_db' if large_db else 'normal',
            'guard': 'ghidra_whole_large_db_guard.py' if large_db else 'ghidra_whole_guard.py',
            'maximum_wall': 1200, 'file_mib': 1024 if large_db else 256, 'cpu_soft': 900, 'cpu_hard': 960}


def run_process(command, attempt, state, wall, large_db=False, interrupt_probe=False, long_import=False):
    bounds = profile_bounds(large_db, long_import)
    require(1 <= wall <= bounds['maximum_wall'], 'invalid stage wall budget')
    before_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic()
    reason = None
    peak = 0
    cpu_samples = {}
    next_storage_check = started
    stdout = attempt / 'service.stdout.log'
    stderr = attempt / 'service.stderr.log'
    with stdout.open('xb') as out, stderr.open('xb') as err:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
            env={'PATH': '/usr/bin', 'LANG': 'C.UTF-8'}, close_fds=True, start_new_session=True,
            preexec_fn=partial(child_limits, 512, bounds['file_mib'] * 1024**2))
        try:
            while process.poll() is None:
                rss, processes = tree_resources(process.pid, cpu_samples)
                peak = max(peak, rss)
                now = time.monotonic()
                if now - started >= wall:
                    reason = 'wall_limit'
                elif rss > 8 * 1024**3:
                    reason = 'sampled_rss_limit'
                elif processes > 40:
                    reason = 'process_watchdog'
                elif stdout.stat().st_size + stderr.stat().st_size > 16 * 1024**2:
                    reason = 'log_output_limit'
                elif interrupt_probe and ((attempt / 'exports/qualification.pause').exists()
                       or any((attempt / 'exports').glob('*/qualification.pause'))):
                    reason = 'qualification_interruption'
                if now >= next_storage_check:
                    if shutil.disk_usage(state).free < MINIMUM_FREE:
                        reason = 'disk_headroom'
                    elif storage_size(state) > MAXIMUM_STATE:
                        reason = 'state_storage_watchdog'
                    next_storage_check = now + 1
                if reason:
                    os.killpg(process.pid, signal.SIGKILL)
                    break
                time.sleep(0.05)
            code = process.wait()
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
    after_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    receipt = {'returncode': code, 'stop_reason': reason, 'wall_seconds': round(time.monotonic() - started, 3),
               'sampled_peak_rss': peak, 'hard_rss_cap': False,
               'waited_outer_cpu_seconds': round(after_usage.ru_utime + after_usage.ru_stime
                    - before_usage.ru_utime - before_usage.ru_stime, 3),
               'sampled_process_tree_cpu_seconds': round(sum(cpu_samples.values()) / os.sysconf('SC_CLK_TCK'), 3),
               'cpu_sampling_limit': 'Processes that start/exit between samples and final unsampled ticks may be missed.',
               'database_file_mib': bounds['file_mib'], 'resource_profile': bounds['name'],
               'cpu_seconds_soft': bounds['cpu_soft'], 'cpu_seconds_hard': bounds['cpu_hard'],
               'command': command, 'stdout': stdout.name, 'stderr': stderr.name}
    atomic_json(attempt / 'service.run.json', receipt)
    return receipt


@contextmanager
def command(root, toolkit, records, module, request_path, generation, output, bridge,
            mode, seconds, omission=None, large_db=False, long_import=False):
    bounds = profile_bounds(large_db, long_import)
    applications = sorted((toolkit / 'ghidra/app').glob('ghidra_*_PUBLIC'))
    runtimes = sorted((toolkit / '_runtime/java').glob('jdk-*'))
    require(len(applications) == len(runtimes) == 1, 'ambiguous installed Ghidra/JDK')
    require(omission in (None, 'script', 'request'), 'invalid omission control')
    with tempfile.TemporaryDirectory(prefix='ambrosia-whole-module-') as temporary:
        mounts = Path(temporary)
        (mounts / 'modules').mkdir()
        (mounts / 'request.json').touch()
        for item in records:
            (mounts / 'modules' / item['name']).touch()
        args = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
                '--hostname', 'analysis', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
                '--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib', '--ro-bind', '/lib64', '/lib64',
                '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
                '--ro-bind', str(mounts), '/input']
        for item in records:
            args += ['--ro-bind', str(Path(item['path']).resolve(strict=True)), '/input/modules/' + item['name']]
        args += ['--bind' if omission == 'request' else '--ro-bind', str(request_path), '/input/request.json',
                 '--ro-bind', str(applications[0]), '/ghidra', '--ro-bind', str(runtimes[0]), '/jdk',
                 '--ro-bind', str(root / 'autonomy' / bounds['guard']), '/guard.py',
                 '--ro-bind', str(bridge), '/wxbridge.so',
                 '--bind' if omission == 'script' else '--ro-bind', str(root / 'ghidra_whole_scripts'), '/scripts',
                 '--bind', str(generation), '/state', '--bind', str(output), '/output', '--clearenv']
        for key, value in {'PATH': '/nonexistent', 'HOME': '/state/home', 'TMPDIR': '/state/tmp',
                           'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'}.items():
            args += ['--setenv', key, value]
        args += ['--chdir', '/state', '--', '/usr/bin/python3', '-I', '-S', '-B', '/guard.py',
                 mode, module['name'], module['sha256'], sha256(request_path), str(seconds)]
        yield args


def verify_saved_programs(log, selected, mode):
    require(mode in ('import', 'analyze'), 'save verification requires a mutable stage')
    prefix = ('REPORT: Save succeeded for:' if mode == 'import'
              else 'REPORT: Save succeeded for processed file:')
    saved = set()
    for line in log.splitlines():
        if prefix in line:
            saved.add(line.split(prefix, 1)[1].strip().split(' ', 1)[0])
    requested = {'/' + item['name'] for item in selected}
    missing = requested - saved
    require(not missing, 'requested program save receipt missing: ' + ', '.join(sorted(missing)))
    require('REPORT: Save failed' not in log and 'REPORT: Error trying to save changes' not in log,
            'requested program checkpoint contains a save failure')


def run_stage(root, toolkit, bundle, module_name, state, label, mode, bridge, bridge_hash,
              toolchain_file, expectations=None, seconds=60, wall=1200, omission=None, large_db=False,
              batch_start=0, batch_count=64, interrupt_probe=False, long_import=False):
    require(mode in ('--self-check', 'import', 'analyze', 'inspect'), 'unknown whole-module stage')
    bounds = profile_bounds(large_db, long_import)
    require(not long_import or mode in ('--self-check', 'import', 'inspect'),
            'long-import profile admits import and inspection only')
    require(1 <= wall <= bounds['maximum_wall'], 'invalid stage wall budget')
    label = identifier(label)
    records = module_records(bundle)
    require(1 <= seconds <= 300, 'analysis slice exceeds bound')
    require(not expectations or bundle['purpose'] == 'authored_qualification', 'fixture contracts require authored inputs')
    require(not omission or bundle['purpose'] == 'authored_qualification', 'omission controls require authored inputs')
    require(not interrupt_probe or (bundle['purpose'] == 'authored_qualification' and mode == 'analyze'),
            'interruption probe requires authored analysis')
    bridge = regular(bridge, 1024 * 1024)
    require(sha256(bridge) == bridge_hash, 'interpreter adapter identity changed')
    toolchain_file = regular(toolchain_file, 8 * 1024**2)
    toolchain_identity = sha256(toolchain_file)
    toolchain_record = read_json(toolchain_file, 8 * 1024**2)
    require(pins(toolkit, root.parents[1]) == toolchain_record, 'toolchain differs from verified receipt')
    state = Path(state)
    require(state.is_relative_to(root / 'work/private'), 'state must remain private')
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    require(not state.is_symlink() and state.stat().st_mode & 0o077 == 0, 'state is not private')
    require(shutil.disk_usage(state).free >= MINIMUM_FREE, 'insufficient filesystem headroom')
    source_hashes = {name: sha256(root / name) for name in SOURCE_FILES}
    portable_records = [{key: item[key] for key in ('name', 'sha256', 'bytes', 'image_base', 'sections')}
                        for item in records]
    core = {'schema': 1, 'sources': source_hashes, 'toolchain': toolchain_identity,
            'bridge': bridge_hash, 'modules': portable_records, 'language': 'x86:LE:64:default',
            'compiler': 'windows', 'analysis': 'Ghidra default auto-analysis, bounded per-file pass'}
    core_hash = digest_object(core)
    with exclusive(state / 'controller.lock'):
        previous = read_json(state / 'current.json') if (state / 'current.json').exists() else None
        if previous:
            require(previous['core_sha256'] == core_hash, 'stale project/tool/settings identity')
            old_generation = state / previous['generation']
            require(persistent_tree(old_generation) == previous['saved_tree'], 'saved database/cache changed')
        else:
            old_generation = None
        imported = (previous or {}).get('modules', {})
        selected = select_records(records, module_name, mode, imported, batch_start, batch_count)
        module = selected[0]
        for item in records:
            path = regular(item['path'], 256 * 1024**2)
            require(path.stat().st_size == item['bytes'] and sha256(path) == item['sha256'], 'bundle input changed')
            require(not path.is_relative_to(state), 'writable state aliases read-only input')
        attempt = state / 'attempts' / label
        generation = state / 'generations' / label
        require(not attempt.exists() and not generation.exists(), 'attempt label already exists')
        attempt.mkdir(parents=True, mode=0o700)
        generation.mkdir(parents=True, mode=0o700)
        for name in ('projects', 'settings', 'cache', 'home', 'tmp'):
            if old_generation and name in ('projects', 'settings', 'cache'):
                shutil.copytree(old_generation / name, generation / name)
            else:
                (generation / name).mkdir(mode=0o700)
        (generation / 'hosts').write_text('127.0.0.1 analysis\n')
        output = attempt / 'exports'
        output.mkdir(mode=0o700)
        def make_request(item):
            request = {'schema': 1, 'mode': mode, 'core_sha256': core_hash,
                       'module': {key: item[key] for key in ('name', 'sha256', 'bytes', 'image_base', 'sections')},
                       'providers': {entry['name'].lower(): entry['name'] for entry in records},
                       'require_provider_files': all(entry['name'] in imported for entry in records),
                       'qualification_pause': bool(interrupt_probe and item['name'] == module['name'])}
            contracts = expectations or {}
            if 'per_module' in contracts:
                contracts = contracts['per_module'].get(item['name'], {})
            elif module_name is None:
                require(not contracts, 'batch fixture contracts must be indexed by module')
            for key in ('expect_functions', 'expect_data', 'expect_prototypes', 'define_prototypes'):
                request[key] = contracts.get(key, [])
            require(len(request['expect_functions']) <= 16 and len(request['expect_data']) <= 32,
                    'fixture expectations exceed bounds')
            return request

        request = make_request(module)
        if module_name is None:
            request['batch_requests'] = {item['name']: make_request(item) for item in selected}
        request_path = attempt / 'request.json'
        atomic_json(request_path, request)
        require(request_path.stat().st_size <= 1024 * 1024, 'request exceeds bound')
        atomic_json(attempt / 'core.json', core)
        with command(root, toolkit, records, module, request_path, generation, output, bridge,
                     mode, seconds, omission, large_db, long_import) as invocation:
            receipt = run_process(invocation, attempt, state, wall, large_db=large_db,
                                  interrupt_probe=interrupt_probe, long_import=long_import)
        source_unchanged = all(sha256(root / name) == value for name, value in source_hashes.items())
        input_unchanged = all(sha256(Path(item['path'])) == item['sha256'] for item in records)
        require(source_unchanged and input_unchanged and sha256(bridge) == bridge_hash
                and sha256(toolchain_file) == toolchain_identity
                and pins(toolkit, root.parents[1]) == toolchain_record, 'analysis inputs changed')
        if receipt['returncode'] != 0 or receipt['stop_reason'] is not None:
            atomic_json(attempt / 'result.json', {'accepted': False, 'reason': 'service_failed', 'receipt': receipt})
            return {'accepted': False, 'attempt': label, 'reason': 'service_failed'}
        lines = (attempt / 'service.stdout.log').read_text().splitlines()
        guards = [json.loads(line)['ghidra_guards'] for line in lines if line.startswith('{"ghidra_guards":')]
        require(len(guards) == 1 and len(guards[0]) == 41 and all(guards[0].values()),
                'missing or failed guard receipt')
        if mode == '--self-check':
            result = {'accepted': True, 'guard_count': len(guards[0]), 'self_check_only': True, 'attempt': label}
            atomic_json(attempt / 'result.json', result)
            return result
        report_paths = {item['name']: (output / item['name'] / 'report.json'
                        if module_name is None else output / 'report.json') for item in selected}
        if not all(path.exists() for path in report_paths.values()):
            result = {'accepted': False, 'reason': 'no_complete_script_receipt', 'attempt': label}
            atomic_json(attempt / 'result.json', result)
            return result
        reports = {}
        for item in selected:
            report = read_json(report_paths[item['name']], 8 * 1024**2)
            flags = ('inspection_complete', 'no_wx_maps', 'target_code_executed', 'analysis_timed_out')
            require(all(type(report.get(key)) is bool for key in flags),
                    'script receipt flags missing or invalid')
            require(report['inspection_complete'] and report['request_sha256'] == sha256(request_path)
                    and report['input_sha256'] == item['sha256'] and report['no_wx_maps']
                    and not report['target_code_executed'], 'script receipt does not match stage')
            reports[item['name']] = report
        require((generation / 'projects/Recovery.gpr').is_file(), 'persistent project missing')
        log = (output / 'ghidra.log').read_text(errors='replace')
        if mode in ('import', 'analyze'):
            verify_saved_programs(log, selected, mode)
        files = {}
        for path in output.rglob('*'):
            require(not path.is_symlink(), 'unexpected export alias')
            if path.is_file():
                files[path.relative_to(output).as_posix()] = {'bytes': path.stat().st_size, 'sha256': sha256(path)}
        all_log_errors = [line for line in log.splitlines() if re.search(r'\bERROR\b', line)]
        # Ghidra falls back to its pinned Java trust store in this offline namespace.
        # Keep that diagnostic, but do not classify it as a failed analysis operation.
        environment_errors = [line for line in all_log_errors
                              if '(UnixSystemTrustKeyStoreUtil) No readable OS CA certificate bundle' in line]
        log_errors = [line for line in all_log_errors if line not in environment_errors]
        atomic_json(attempt / 'error-ledger.json', {'analysis_or_unclassified': log_errors,
                    'offline_trust_store_fallback': environment_errors})
        new_modules = dict(imported)
        for item in selected:
            name = item['name']
            report = reports[name]
            status = dict(imported.get(name, {}))
            status['input_sha256'] = item['sha256']
            status['function_count'] = report['function_count']
            status['context_verified'] = True
            status['analysis_settings_sha256'] = report['analysis_settings_sha256']
            status['coverage'] = report['coverage']
            status['bookmark_counts'] = report['bookmark_counts']
            if mode == 'import':
                status['import_attempt'] = label
            else:
                status['reopen_attempt'] = label
            if mode == 'analyze':
                status['analysis_attempt'] = label
                status['analysis_pass_completed'] = (not report['analysis_timed_out'] and not log_errors
                                                     and not report['bookmark_counts'].get('Error', 0))
                status['analysis_timed_out'] = report['analysis_timed_out']
                status['analysis_log_errors'] = log_errors
            new_modules[name] = status
        saved = persistent_tree(generation)
        activated = {'schema': 1, 'core_sha256': core_hash,
                     'generation': generation.relative_to(state).as_posix(),
                     'saved_tree': saved, 'modules': new_modules}
        atomic_json(attempt / 'artifact-hashes.json', files)
        atomic_json(attempt / 'saved-generation.json', activated)
        result = {'accepted': True, 'attempt': label, 'guard_count': len(guards[0]),
                  'function_count': sum(report['function_count'] for report in reports.values()),
                  'processed_modules': len(reports), 'analysis_requested': mode == 'analyze',
                  'analysis_timed_out': any(report['analysis_timed_out'] for report in reports.values()),
                  'module_count': len(new_modules), 'recovery_complete': False}
        atomic_json(state / 'current.json', activated)
        atomic_json(attempt / 'result.json', result)
        return result
