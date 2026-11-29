"""Sequential, resumable reviewed-case pipeline. Unknown cases stay held."""
import json
import base64
import hashlib
import os
from pathlib import Path
import shutil
import time

from autonomy.configuration import load, verify_tools, verify_case
from autonomy.ghidra import command as ghidra_command
from autonomy.processes import exclusive, last_json, run
from autonomy.records import (atomic_json, code_digest, public_summary, read_json,
                               regular, require, sha256, transition)
from autonomy.strict import command as strict_command


def prepare(root, config_path):
    config, registry = load(config_path)
    verify_tools(config)
    require(sha256(regular(config['image'], 256 * 1024**2)) == config['input_sha256'], 'image changed')
    campaign = Path(config['campaign'])
    require(campaign.resolve().is_relative_to((Path(root) / 'work/private').resolve()),
            'campaign must remain inside this project private work')
    require(not campaign.exists(), 'campaign already exists; use resume')
    campaign.mkdir(parents=True, mode=0o700)
    jobs = []
    for case in registry['cases'][:config['budgets']['jobs']]:
        verify_case(case, config['input_sha256'])
        jobs.append({'id': case['id'], 'state': 'queued', 'attempts': 0, 'receipts': {}})
    state = {'schema': 1, 'config_sha256': sha256(config_path), 'code_sha256': code_digest(root),
             'toolchain_sha256': config['toolchain_sha256'], 'jobs': jobs,
             'started': False, 'wall_seconds_used': 0.0, 'stopped': None}
    atomic_json(campaign / 'state.json', state)
    return public_summary(jobs)


def make_review(root, case, directory):
    review = directory / 'review'
    private = review / 'work/private'
    private.mkdir(parents=True, mode=0o700)
    (review / 'tools').mkdir()
    (review / 'autonomy').mkdir()
    for name in ('pe_inventory.py', 'llvm_decode.py', 'inventory.py'):
        shutil.copyfile(Path(root) / 'tools' / name, review / 'tools' / name)
    shutil.copyfile(Path(root) / 'autonomy/static_worker.py', review / 'autonomy/static_worker.py')
    shutil.copyfile(case['target'], private / 'target.json')
    shutil.copyfile(case['harness'], private / 'validate_recovery.py')
    shutil.copytree(case['source'], private / 'recovery-source')
    return review, private


def stage_ok(receipt):
    require(receipt['returncode'] == 0 and not receipt['timed_out'] and receipt['stop_reason'] is None,
            'stage failed; evidence retained')


def write_target_snapshot(result, target, directory):
    require(result.get('independent_decoders_agree') is True
            and result.get('reviewed_target_matches') is True
            and result.get('game_code_executed') is False, 'static admission failed')
    payload = base64.b64decode(result['code_base64'], validate=True)
    require(len(payload) == target['size'] and 1 <= len(payload) <= 64,
            'target snapshot length mismatch')
    require(hashlib.sha256(payload).hexdigest() == target['code_sha256']
            and result['input_sha256'] == target['input_sha256'], 'target snapshot fingerprint mismatch')
    address = result['virtual_address']
    require(type(address) is int and 0 <= address <= 2**64 - len(payload), 'invalid original virtual address')
    path = Path(directory) / 'target.bin'
    with path.open('xb') as stream:
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(0o600)
    return path, address


def execute_case(root, config, case, job, campaign, deadline, save):
    target = verify_case(case, config['input_sha256'])
    job['attempts'] += 1
    # A resumed case gets fresh endpoints and artifacts. Successful receipts are
    # historical evidence, never permission to skip current hash gates.
    directory = campaign / job['id'] / ('attempt-' + str(job['attempts']))
    directory.mkdir(parents=True, mode=0o700)
    review, private = make_review(root, case, directory)
    job['state'] = 'queued'
    job['receipts'] = {}
    save()
    bootstrap = Path(config['workspace']) / 'scripts/isolation_bootstrap.py'
    capstone = Path(config['toolkit']) / '_runtime/python/capstone'
    with strict_command(config['image'], review, bootstrap, '/review/autonomy/static_worker.py', capstone) as command:
        receipt = run(command, directory, 'instruction-check', 60, deadline, 512 * 1024**2)
    stage_ok(receipt)
    result = last_json(directory / receipt['stdout'])
    snapshot, address = write_target_snapshot(result, target, directory)
    transition(job, 'queued', 'checked', receipt)
    save()
    output = directory / 'ghidra'
    cache = campaign / 'ghidra-cache' / job['id']
    if (cache / 'projects/Recovery.gpr').exists() and not (cache / 'import.json').exists():
        preserved = campaign / ('unfinished-ghidra-cache-' + str(len(list(campaign.glob('unfinished-ghidra-cache-*'))) + 1))
        cache.rename(preserved)
    with ghidra_command(root, config['toolkit'], snapshot, output, cache,
                        0, target['size'], bridge=config['_bridge'], large_files=True, raw_base=address) as command:
        receipt = run(command, directory, 'ghidra', config['budgets']['ghidra_seconds'], deadline,
                      fd_limit=512, file_limit=256 * 1024**2)
    stage_ok(receipt)
    decompiled = read_json(output / 'decompile.json')
    require(decompiled['completed'] is True and decompiled['function_bytes'] == target['size']
            and decompiled['game_code_executed'] is False and decompiled.get('no_wx_maps') is True,
            'Ghidra did not finish the reviewed target')
    regular(output / 'decompiled.c', 65536)
    atomic_json(cache / 'import.json', {'input_sha256': sha256(snapshot)})
    transition(job, 'checked', 'decompiled', receipt)
    save()
    helper = Path(config['workspace']) / 'scripts/build_native_isolated.py'
    command = ['/usr/bin/python3', '-I', '-B', str(Path(root) / 'tools/compile_probe.py'),
               '--source', str(private / 'recovery-source'), '--output', str(private / 'build-final'),
               '--compiler-helper', str(helper)]
    receipt = run(command, directory, 'compiler', 120, deadline)
    stage_ok(receipt)
    build = read_json(private / 'build-final/build.json')
    require(build['inputs_unchanged'] and len(build['results']) == 2
            and all(step['returncode'] == 0 for step in build['results']), 'compiler gate failed')
    require(build['source_sha256'] == case['source_sha256'], 'compiled source differs from review')
    require(sha256(private / 'build-final/probe.so') == build['artifact_sha256'], 'ELF identity changed')
    transition(job, 'decompiled', 'compiled', receipt)
    save()
    verify_case(case, config['input_sha256'])
    require(sha256(config['image']) == config['input_sha256'], 'image changed before execution')
    with strict_command(config['image'], review, bootstrap, '/review/work/private/validate_recovery.py') as command:
        receipt = run(command, directory, 'differential', 60, deadline, 512 * 1024**2)
    stage_ok(receipt)
    result = last_json(directory / receipt['stdout'])
    require(result['differential_cases'] > 0 and result['mismatches'] == 0
            and result['negative_control_mismatches'] > 0 and result['original_leaf_executed'] is True
            and result['full_game_executed'] is False and result['code_page_private_rx'] is True
            and result['simultaneous_wx_requested'] is False, 'differential evidence gate failed')
    transition(job, 'compiled', 'validated', receipt)
    job['result'] = result
    job.pop('private_failure', None)
    job['decompiled_sha256'] = sha256(output / 'decompiled.c')
    save()


def discover(root, config, registry, state, campaign, deadline):
    directory = campaign / ('discovery-' + str(len(list(campaign.glob('discovery-*'))) + 1))
    directory.mkdir(mode=0o700)
    review = directory / 'review'
    (review / 'tools').mkdir(parents=True)
    for name in ('pe_inventory.py', 'llvm_decode.py', 'inventory.py'):
        shutil.copyfile(Path(root) / 'tools' / name, review / 'tools' / name)
    bootstrap = Path(config['workspace']) / 'scripts/isolation_bootstrap.py'
    with strict_command(config['image'], review, bootstrap, '/review/tools/inventory.py',
                        arguments=('/src/game_scarlett_master.exe', config['input_sha256'])) as command:
        receipt = run(command, directory, 'inventory', 60, deadline, 512 * 1024**2)
    stage_ok(receipt)
    inventory = last_json(directory / receipt['stdout'])
    require(inventory['summary']['input_hash_matches'] and not inventory['summary']['game_code_executed'],
            'discovery identity gate failed')
    known = set()
    for case in registry['cases']:
        target = verify_case(case, config['input_sha256'])
        known.add((target['rva'], target['size'], target['code_sha256']))
    held = []
    for index, candidate in enumerate(inventory['private_candidates']):
        key = candidate['rva'], candidate['size'], candidate['sha256']
        if key not in known:
            held.append({'id': 'discovered-' + str(index + 1), 'state': 'held',
                         'reason': 'no_reviewed_execution_contract', 'candidate': candidate})
    # Refresh discovery holds; successful reviewed jobs and their evidence persist.
    state['jobs'] = [job for job in state['jobs'] if job.get('reason') != 'no_reviewed_execution_contract'] + held
    state['discovery_receipt'] = receipt
    atomic_json(directory / 'held.json', held)


def execute(root, config_path, readiness, explicit_execute, resume=False):
    hold = read_json(Path(root) / 'config/BUILD-ONLY.json')
    require(hold.get('launch_enabled') is True, 'construction hold is active')
    config, registry = load(config_path)
    require(explicit_execute and config['execution_enabled'] is True, 'execution is disabled')
    ready = read_json(readiness)
    require(ready.get('schema') == 1 and ready.get('passed') is True,
            'full-pipeline readiness receipt missing')
    require(ready['code_sha256'] == code_digest(root), 'pipeline changed since readiness checks')
    require(ready['toolchain_sha256'] == verify_tools(config), 'toolchain changed since readiness checks')
    require(ready.get('synthetic_pipeline') is True and ready.get('ghidra_profile') is True,
            'integration/profile checks were not completed')
    bridge = regular(Path(root) / ready['bridge_relative'], 1024 * 1024)
    require(sha256(bridge) == ready['bridge_sha256'], 'interpreter adapter identity changed')
    config['_bridge'] = str(bridge)
    campaign = Path(config['campaign'])
    require(campaign.resolve().is_relative_to((Path(root) / 'work/private').resolve()),
            'campaign must remain inside this project private work')
    state_path = campaign / 'state.json'
    if not state_path.exists():
        prepare(root, config_path)
    with exclusive(campaign / 'controller.lock'):
        state = read_json(state_path)
        require(state['config_sha256'] == sha256(config_path) and state['code_sha256'] == code_digest(root),
                'campaign inputs changed; prepare a new campaign')
        require(not state['started'] or resume, 'existing campaign requires explicit resume')
        budget = config['budgets']['campaign_seconds'] - state['wall_seconds_used']
        require(budget > 0, 'campaign wall budget exhausted')
        deadline = time.monotonic() + budget
        start = time.monotonic()
        state['started'] = True
        state['stopped'] = None
        cases = {case['id']: case for case in registry['cases']}

        def save():
            atomic_json(state_path, state)

        save()
        try:
            discover(root, config, registry, state, campaign, deadline)
            save()
            for job in state['jobs']:
                if job['state'] in ('validated', 'held'):
                    continue
                require(time.monotonic() < deadline, 'campaign wall budget exhausted')
                try:
                    execute_case(root, config, cases[job['id']], job, campaign, deadline, save)
                except Exception as error:
                    job['state'] = 'failed'
                    # The detailed exception can contain paths/addresses and stays private.
                    job['private_failure'] = str(error)
                    state['stopped'] = 'stage_failure'
                    save()
                    break
        finally:
            state['wall_seconds_used'] += time.monotonic() - start
            save()
        summary = public_summary(state['jobs'])
        atomic_json(campaign / 'summary.json', summary)
        return summary
