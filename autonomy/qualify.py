"""Validate the completed pipeline using authored fixtures; never open a retail input."""
import argparse
import json
from pathlib import Path
import shutil
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
from autonomy.controller import execute
from autonomy.ghidra import command as ghidra_command
from autonomy.processes import last_json, run
from autonomy.records import atomic_json, code_digest, require, sha256
from fixture_factory import create


def successful(receipt):
    require(receipt['returncode'] == 0 and receipt['stop_reason'] is None, 'qualification stage failed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--toolkit', type=Path, required=True)
    parser.add_argument('--toolchain', type=Path, required=True)
    parser.add_argument('--label', required=True)
    args = parser.parse_args()
    args.workspace = args.workspace.resolve(strict=True)
    args.toolkit = args.toolkit.resolve(strict=True)
    args.toolchain = args.toolchain.resolve(strict=True)
    destination = ROOT / 'work/private/autonomy' / args.label
    require(not destination.exists(), 'qualification evidence must be preserved')
    destination.mkdir(parents=True, mode=0o700)
    # All implementation and test files must exist before any tool validation.
    for relative in ('autodecomp.py', 'autonomy/controller.py', 'autonomy/static_worker.py',
                     'autonomy/jvm_wx.cpp', 'autonomy/ghidra_guard.py',
                     'ghidra_scripts/SafeDecompile.java', 'tests/test_autonomy.py',
                     'tests/fixture_harness.py', 'docs/autonomous-pipeline.md'):
        require((ROOT / relative).is_file(), 'pipeline construction is incomplete')
    source_digest = code_digest(ROOT)
    isolated = args.workspace / 'scripts/run_isolated.py'
    for label, script in (('controller-unit', 'test_autonomy.py'), ('inventory-unit', 'test_inventory.py')):
        receipt = run(['/usr/bin/python3', '-I', str(isolated), '--source', str(ROOT),
            '--evidence', str(destination / 'unit-evidence'), '--label', label,
            '--timeout', '30', '--', '/src/tests/' + script], destination, label, 40)
        successful(receipt)
    bridge_source = destination / 'bridge-source'
    bridge_source.mkdir()
    shutil.copyfile(ROOT / 'autonomy/jvm_wx.cpp', bridge_source / 'recovered.cpp')
    (bridge_source / 'abi_bridge.cpp').write_text('// No additional source.\n', encoding='utf-8', newline='\n')
    bridge_build = destination / 'bridge-build'
    compiler = ['/usr/bin/python3', '-I', str(ROOT / 'tools/compile_probe.py'),
        '--source', str(bridge_source), '--output', str(bridge_build),
        '--compiler-helper', str(args.workspace / 'scripts/build_native_isolated.py')]
    successful(run(compiler, destination, 'bridge-compiler', 120))
    omission = compiler.copy()
    omission[omission.index('--output') + 1] = str(destination / 'bridge-compiler-omission')
    omission.append('--omission-writable-source')
    receipt = run(omission, destination, 'bridge-compiler-omission', 60)
    require(receipt['returncode'] != 0, 'writable compiler source omission did not fail')
    image, recovered, target = create(destination / 'fixture')
    bridge = bridge_build / 'probe.so'
    build_record = json.loads((bridge_build / 'build.json').read_text())
    require(build_record['inputs_unchanged'] and build_record['artifact_sha256'] == sha256(bridge),
            'interpreter adapter artifact gate failed')
    require(build_record['source_sha256']['recovered.cpp'] == sha256(ROOT / 'autonomy/jvm_wx.cpp'),
            'interpreter adapter source gate failed')
    for label, omit, expected in (('ghidra-guard', False, 0), ('ghidra-guard-omission', True, 1)):
        with ghidra_command(ROOT, args.toolkit, image, destination / label,
                destination / (label + '-cache'), target['rva'], target['size'],
                self_check=True, omission=omit, bridge=bridge, large_files=True) as command:
            receipt = run(command, destination, label, 30, fd_limit=512, file_limit=256 * 1024**2)
        if expected == 0:
            successful(receipt)
            checks = last_json(destination / receipt['stdout']).get('ghidra_guards', {})
            require(len(checks) >= 32 and all(checks.values()), 'guard receipt is missing or incomplete')
        else:
            require(receipt['returncode'] != 0, 'writable-script omission did not fail')
    with ghidra_command(ROOT, args.toolkit, image, destination / 'native-launch',
            destination / 'native-launch-cache', target['rva'], target['size'],
            exec_check=True, bridge=bridge, large_files=True) as command:
        successful(run(command, destination, 'native-launch', 60, fd_limit=512, file_limit=256 * 1024**2))
    project = destination / 'synthetic-project'
    project.mkdir()
    for name in ('autonomy', 'ghidra_scripts', 'tools'):
        shutil.copytree(ROOT / name, project / name)
    private = project / 'work/private'
    private.mkdir(parents=True, mode=0o700)
    atomic_json(project / 'config/BUILD-ONLY.json', {'launch_enabled': True})
    shutil.copyfile(bridge, private / 'bridge.so')
    atomic_json(private / 'target.json', target)
    harness = ROOT / 'tests/fixture_harness.py'
    registry = {'schema': 1, 'cases': [{'id': 'authored-zero', 'reviewed': True,
        'target': str(private / 'target.json'), 'target_sha256': sha256(private / 'target.json'),
        'harness': str(harness), 'harness_sha256': sha256(harness), 'source': str(recovered),
        'source_sha256': {name: sha256(recovered / name) for name in ('recovered.cpp', 'abi_bridge.cpp')}}]}
    atomic_json(private / 'registry.json', registry)
    config = {'schema': 1, 'execution_enabled': True, 'image': str(image),
        'input_sha256': target['input_sha256'], 'workspace': str(args.workspace), 'toolkit': str(args.toolkit),
        'registry': str(private / 'registry.json'), 'registry_sha256': sha256(private / 'registry.json'),
        'toolchain': str(args.toolchain), 'toolchain_sha256': sha256(args.toolchain),
        'campaign': str(private / 'campaign'),
        'budgets': {'jobs': 1, 'campaign_seconds': 600, 'ghidra_seconds': 180}}
    atomic_json(private / 'config.json', config)
    provisional = {'schema': 1, 'passed': True, 'code_sha256': code_digest(project),
        'toolchain_sha256': sha256(args.toolchain), 'synthetic_pipeline': True, 'ghidra_profile': True,
        'bridge_relative': 'work/private/bridge.so', 'bridge_sha256': sha256(bridge)}
    atomic_json(private / 'ready.json', provisional)
    summary = execute(project, private / 'config.json', private / 'ready.json', True)
    require(summary['states'].get('validated') == 1 and summary['states'].get('held') == 1
            and summary['states'].get('failed', 0) == 0,
            'authored end-to-end campaign did not validate')
    resumed = execute(project, private / 'config.json', private / 'ready.json', True, resume=True)
    require(resumed['states'] == summary['states'], 'completed/held jobs changed during resume')
    # Reusing the persistent project exercises -process, not another import.
    cache = private / 'campaign/ghidra-cache/authored-zero'
    snapshot = private / 'campaign/authored-zero/attempt-1/target.bin'
    with ghidra_command(ROOT, args.toolkit, snapshot, destination / 'persistent-reuse', cache,
                        0, target['size'], bridge=bridge, large_files=True,
                        raw_base=0x140000000 + target['rva']) as command:
        successful(run(command, destination, 'persistent-reuse', 180, fd_limit=512, file_limit=256 * 1024**2))
    require(code_digest(ROOT) == source_digest, 'pipeline source changed during qualification')
    readiness = {'schema': 1, 'passed': True, 'code_sha256': source_digest,
        'toolchain_sha256': sha256(args.toolchain), 'synthetic_pipeline': True,
        'ghidra_profile': True, 'bridge_relative': str(bridge.relative_to(ROOT)),
        'bridge_sha256': sha256(bridge), 'retail_input_opened': False,
        'production_campaign_started': False}
    atomic_json(ROOT / 'work/private/autonomy/ready.json', readiness)
    print(json.dumps({'qualification_passed': True, 'synthetic_jobs_validated': 1,
                      'production_campaign_started': False, 'retail_input_opened': False}))


if __name__ == '__main__':
    main()
