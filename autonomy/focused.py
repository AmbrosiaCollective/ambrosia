"""Fixed full-context focused body service, isolated from historical profiles."""
from contextlib import contextmanager
from pathlib import Path
import json
import re
import shutil
import tempfile

from autonomy.records import atomic_json, read_json, regular, require, sha256, identifier
from autonomy.processes import exclusive
from autonomy.setup import pins
from autonomy.whole_module import digest_object, module_records, persistent_tree, run_process, verify_saved_programs

SOURCES = ('autonomy/focused.py', 'autonomy/ghidra_focus_guard.py', 'autonomy/whole_module.py',
           'autonomy/records.py', 'autonomy/processes.py', 'autonomy/setup.py',
           'tools/run_focused_analysis.py', 'ghidra_focus_scripts/FocusedFunctions.java')


def validate_plan(plan, module):
    require(plan.get('schema') == 1 and plan.get('input_sha256') == module['sha256'], 'focus plan input identity differs')
    targets = plan.get('targets')
    require(isinstance(targets, list) and 1 <= len(targets) <= 32, 'invalid focus target count')
    occupied = []
    count = 0
    size = 0
    for target in targets:
        begin, end = target['rva'], target['end_rva']
        require(type(begin) is int and type(end) is int and 0 <= begin < end <= 2**32
                and end - begin <= 4096, 'invalid focused body extent')
        require(all(end <= first or begin >= last for first, last in occupied), 'overlapping focused targets')
        occupied.append((begin, end))
        require(re.fullmatch('[0-9a-f]{64}', target['code_sha256']) is not None, 'invalid focused byte hash')
        instructions = target['instructions']
        require(isinstance(instructions, list) and instructions and instructions[0]['rva'] == begin,
                'focused entry instruction missing')
        cursor = begin
        for row in instructions:
            rva, length = row['rva'], row['size']
            require(type(rva) is int and type(length) is int and cursor <= rva < end
                    and 1 <= length <= 15 and rva + length <= end, 'focused instruction overlap or extent')
            cursor = rva + length
            count += 1
        require(cursor == end, 'focused final instruction does not match extent')
        size += end - begin
    require(count <= 8192 and size <= 65536, 'focused plan exceeds aggregate budget')
    require(plan.get('target_executed') is False and plan.get('independent_decoders') == ['Capstone', 'LLVM18'],
            'focus plan needs static independent decoding receipt')
    return targets


def verified_origin(root, origin):
    origin = regular(origin, 2 * 1024**2)
    require(origin.is_relative_to(root / 'work/private') and origin.name == 'saved-generation.json',
            'origin must be a private saved-generation receipt')
    require(origin.parent.parent.name == 'attempts', 'origin receipt has wrong layout')
    state = origin.parents[2]
    saved = read_json(origin)
    generation = (state / saved['generation']).resolve(strict=True)
    require(generation.is_relative_to(state / 'generations') and (generation / 'projects/Recovery.gpr').is_file(),
            'origin generation path invalid')
    require(persistent_tree(generation) == saved['saved_tree'], 'origin database/settings/cache changed')
    core = read_json(origin.parent / 'core.json')
    require(digest_object(core) == saved['core_sha256'], 'origin core receipt differs')
    require(all(sha256(root / name) == digest for name, digest in core['sources'].items()),
            'origin source identity no longer matches reviewed input')
    require(read_json(origin.parent / 'result.json')['accepted'], 'origin stage was not accepted')
    return saved, core, generation


@contextmanager
def focused_command(root, toolkit, records, module, request, generation, output, bridge, mode, omission):
    applications = sorted((toolkit / 'ghidra/app').glob('ghidra_*_PUBLIC'))
    runtimes = sorted((toolkit / '_runtime/java').glob('jdk-*'))
    require(len(applications) == len(runtimes) == 1, 'ambiguous focused toolkit')
    with tempfile.TemporaryDirectory(prefix='ambrosia-focused-') as temporary:
        mounts = Path(temporary)
        (mounts / 'modules').mkdir()
        (mounts / 'request.json').touch()
        for item in records:
            (mounts / 'modules' / item['name']).touch()
        args = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
                '--hostname', 'analysis', '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
                '--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib', '--ro-bind', '/lib64', '/lib64',
                '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--ro-bind', str(mounts), '/input']
        for item in records:
            args += ['--ro-bind', str(Path(item['path']).resolve(strict=True)), '/input/modules/' + item['name']]
        args += ['--bind' if omission == 'request' else '--ro-bind', str(request), '/input/request.json',
                 '--ro-bind', str(applications[0]), '/ghidra', '--ro-bind', str(runtimes[0]), '/jdk',
                 '--ro-bind', str(root / 'autonomy/ghidra_focus_guard.py'), '/guard.py',
                 '--ro-bind', str(bridge), '/wxbridge.so',
                 '--bind' if omission == 'script' else '--ro-bind', str(root / 'ghidra_focus_scripts'), '/scripts',
                 '--bind', str(generation), '/state', '--bind', str(output), '/output', '--clearenv']
        for key, value in {'PATH': '/nonexistent', 'HOME': '/state/home', 'TMPDIR': '/state/tmp',
                           'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8'}.items():
            args += ['--setenv', key, value]
        args += ['--chdir', '/state', '--', '/usr/bin/python3', '-I', '-S', '-B', '/guard.py',
                 mode, module['name'], module['sha256'], sha256(request), '60']
        yield args


def run_stage(root, toolkit, bundle, module_name, origin, plan, state, label, mode, bridge, bridge_hash,
              toolchain, minimum=1, omission=None):
    require(mode in ('--self-check', 'focus', 'inspect'), 'invalid focused mode')
    require(omission in (None, 'script', 'request'), 'invalid focused omission')
    require(not omission or bundle['purpose'] == 'authored_qualification', 'focused omissions need authored inputs')
    records = module_records(bundle)
    selected = [item for item in records if item['name'] == module_name]
    require(len(selected) == 1, 'focus module absent from bundle')
    module = selected[0]
    targets = validate_plan(plan, module)
    require(type(minimum) is int and 1 <= minimum <= len(targets), 'invalid minimum focused bodies')
    origin_saved, origin_core, origin_generation = verified_origin(root, origin)
    require(module_name in origin_saved['modules'], 'focused origin lacks requested program')
    portable = [{key: item[key] for key in ('name', 'bytes', 'sha256', 'image_base', 'sections')} for item in records]
    require(origin_core['modules'] == portable, 'focused bundle differs from origin program set')
    toolchain = regular(toolchain, 8 * 1024**2)
    require(sha256(toolchain) == origin_core['toolchain'] and pins(toolkit, root.parents[1]) == read_json(toolchain, 8 * 1024**2),
            'focused toolkit differs from origin')
    bridge = regular(bridge, 1024**2)
    require(sha256(bridge) == bridge_hash == origin_core['bridge'], 'focused interpreter adapter differs')
    for item in records:
        path = regular(item['path'], 256 * 1024**2)
        require(path.stat().st_size == item['bytes'] and sha256(path) == item['sha256'], 'focused input changed')
    sources = {name: sha256(root / name) for name in SOURCES}
    core = {'sources': sources, 'origin_sha256': sha256(origin), 'origin_core_sha256': origin_saved['core_sha256'],
            'toolchain_sha256': sha256(toolchain), 'bridge_sha256': bridge_hash, 'plan_sha256': digest_object(plan),
            'module': module_name, 'module_input_sha256': module['sha256'], 'minimum': minimum}
    state = Path(state)
    require(state.is_relative_to(root / 'work/private'), 'focus state must be private')
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not state.is_symlink() and state.stat().st_mode & 0o077 == 0, 'focus state permissions invalid')
    label = identifier(label)
    with exclusive(state / 'controller.lock'):
        current = read_json(state / 'current.json') if (state / 'current.json').exists() else None
        if current:
            require(current['core_sha256'] == digest_object(core), 'focused source/request identity changed')
            source = state / current['generation']
            require(persistent_tree(source) == current['saved_tree'], 'focused saved generation changed')
        else:
            require(mode != 'inspect', 'focused inspect requires accepted focused pass')
            source = origin_generation
        require(shutil.disk_usage(state).free >= 16 * 1024**3, 'focused disk headroom insufficient')
        attempt = state / 'attempts' / label
        generation = state / 'generations' / label
        require(not attempt.exists() and not generation.exists(), 'focused label exists')
        attempt.mkdir(mode=0o700, parents=True)
        generation.mkdir(mode=0o700, parents=True)
        for name in ('projects', 'settings', 'cache'):
            shutil.copytree(source / name, generation / name)
        for name in ('home', 'tmp'):
            (generation / name).mkdir(mode=0o700)
        (generation / 'hosts').write_text('127.0.0.1 analysis\n')
        exports = attempt / 'exports'
        exports.mkdir(mode=0o700)
        request = {'schema': 1, 'module': {key: module[key] for key in ('name', 'bytes', 'sha256', 'image_base')}, 'plan': plan}
        request_path = attempt / 'request.json'
        atomic_json(request_path, request)
        require(request_path.stat().st_size <= 1024**2, 'focused request exceeds bound')
        atomic_json(attempt / 'core.json', core)
        with focused_command(root, toolkit, records, module, request_path, generation, exports, bridge, mode, omission) as invocation:
            run = run_process(invocation, attempt, state, 1200, large_db=True)
        unchanged = (all(sha256(root / name) == digest for name, digest in sources.items())
                     and all(sha256(Path(item['path'])) == item['sha256'] for item in records)
                     and sha256(bridge) == bridge_hash and sha256(toolchain) == core['toolchain_sha256']
                     and pins(toolkit, root.parents[1]) == read_json(toolchain, 8 * 1024**2)
                     and persistent_tree(origin_generation) == origin_saved['saved_tree'])
        require(unchanged, 'focused source/tool/input/origin changed')
        def failed(reason):
            result = {'accepted': False, 'reason': reason, 'attempt': label}
            atomic_json(attempt / 'result.json', result)
            return result
        if run['returncode'] != 0 or run['stop_reason'] is not None:
            return failed('focused_service_failed')
        guards = [json.loads(line)['ghidra_guards'] for line in (attempt / 'service.stdout.log').read_text().splitlines()
                  if line.startswith('{"ghidra_guards":')]
        require(len(guards) == 1 and len(guards[0]) == 41 and all(guards[0].values()), 'focused guard receipt missing')
        if mode == '--self-check':
            result = {'accepted': True, 'self_check_only': True, 'guard_count': 41}
            atomic_json(attempt / 'result.json', result)
            return result
        if not (exports / 'report.json').exists():
            return failed('focused_script_receipt_missing')
        report = read_json(exports / 'report.json', 8 * 1024**2)
        require(report['inspection_complete'] is True and report['request_sha256'] == sha256(request_path)
                and report['input_sha256'] == module['sha256'] and report['no_wx_maps'] is True
                and report['target_code_executed'] is False and report['full_autoanalysis_run'] is False,
                'focused report identity/flags differ')
        require(report['requested_bodies'] == len(targets) == len(report['functions']), 'focused report target coverage differs')
        accepted = sum(item['accepted_body'] is True for item in report['functions'])
        require(accepted == report['accepted_bodies'], 'focused accepted-body count differs')
        if accepted < minimum:
            return failed('focused_minimum_body_agreement_not_met')
        for expected, actual in zip(targets, report['functions']):
            require(actual['rva'] == expected['rva'], 'focused function identity differs')
            require(actual['independent_instruction_count'] == len(expected['instructions']), 'focused instruction count differs')
            if actual['accepted_body']:
                require(actual.get('control_flow_closed') is True, 'focused control-flow closure not checked')
                require(actual['planned_body'] == actual['ghidra_computed_body'], 'focused body agreement missing')
            if actual.get('candidate_file'):
                name = actual['candidate_file']
                require(re.fullmatch(r'candidate-[0-9]{2}\.c', name) is not None, 'unsafe focused output name')
                require(sha256(regular(exports / name, 65536)) == actual['candidate_sha256'], 'focused C candidate differs')
        log = (exports / 'ghidra.log').read_text()
        if mode == 'focus':
            verify_saved_programs(log, [module], 'analyze')
        errors = [line for line in log.splitlines() if re.search(r'\bERROR\b', line)
                  and '(UnixSystemTrustKeyStoreUtil) No readable OS CA certificate bundle' not in line]
        if errors:
            atomic_json(attempt / 'errors.json', errors)
            return failed('focused_ghidra_errors')
        artifacts = {path.relative_to(exports).as_posix(): {'bytes': path.stat().st_size, 'sha256': sha256(path)}
                     for path in exports.iterdir() if path.is_file()}
        saved = {'core_sha256': digest_object(core), 'generation': generation.relative_to(state).as_posix(),
                 'saved_tree': persistent_tree(generation), 'accepted_bodies': accepted,
                 'origin_sha256': core['origin_sha256']}
        result = {'accepted': True, 'mode': mode, 'requested_bodies': len(targets), 'accepted_bodies': accepted,
                  'decompiled_candidates': sum(bool(item.get('candidate_file')) for item in report['functions']),
                  'target_code_executed': False, 'semantic_recovery_complete': False}
        atomic_json(attempt / 'artifact-hashes.json', artifacts)
        atomic_json(attempt / 'saved-generation.json', saved)
        atomic_json(state / 'current.json', saved)
        atomic_json(attempt / 'result.json', result)
        return result
