"""Qualify the fixed static batch service using authored input only."""
import argparse
import base64
import json
from pathlib import Path
import shutil
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
from autonomy.batch_plan import parse
from autonomy.ghidra_batch import command
from autonomy.processes import last_json, run
from autonomy.records import atomic_json, require, sha256
from autonomy.strict import command as strict_command
from fixture_factory import create


def success(result):
    require(result['returncode'] == 0 and result['stop_reason'] is None, 'qualification stage failed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--toolkit', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--bridge', type=Path, required=True)
    parser.add_argument('--bridge-sha256', required=True)
    args = parser.parse_args()
    destination = args.output.resolve()
    require(destination.is_relative_to(ROOT / 'work/private') and not destination.exists(),
            'qualification requires fresh private output')
    destination.mkdir(parents=True, mode=0o700)
    require(sha256(args.bridge) == args.bridge_sha256, 'interpreter adapter hash mismatch')
    build = json.loads((args.bridge.parent / 'build.json').read_text())
    require(build['artifact_sha256'] == args.bridge_sha256
            and build['source_sha256']['recovered.cpp'] == sha256(ROOT / 'autonomy/jvm_wx.cpp'),
            'interpreter adapter source/artifact gate failed')
    files = [ROOT / name for name in ('autonomy/batch_plan.py', 'autonomy/ghidra_batch.py',
             'autonomy/ghidra_batch_guard.py', 'ghidra_scripts/StartupBatch.java',
             'tools/prepare_startup_batch.py', 'tools/qualify_startup_batch.py',
             'tests/test_batch_plan.py')]
    pins = {str(path.relative_to(ROOT)): sha256(path) for path in files}
    atomic_json(destination / 'source-pins.json', pins)
    review = destination / 'review'
    for directory in ('autonomy', 'tools', 'tests'):
        (review / directory).mkdir(parents=True)
    for path in (ROOT / 'autonomy').glob('*.py'):
        shutil.copyfile(path, review / 'autonomy' / path.name)
    for name in ('pe_inventory.py', 'pe_startup.py', 'llvm_decode.py', 'x64_flow.py',
                 'startup_graph.py', 'prepare_startup_batch.py'):
        shutil.copyfile(ROOT / 'tools' / name, review / 'tools' / name)
    shutil.copyfile(ROOT / 'tests/test_batch_plan.py', review / 'tests/test_batch_plan.py')
    image, _, _ = create(destination / 'fixture')
    data = bytearray(image.read_bytes())
    data[512:524] = bytes.fromhex('85 c9 74 07 e8 17 00 00 00 01 c8 c3')
    data[544:548] = bytes.fromhex('8d 41 07 c3')
    struct.pack_into('<III', data, 1024, 0x1000, 0x100c, 0x2040)
    struct.pack_into('<III', data, 1036, 0x1020, 0x1024, 0x2044)
    struct.pack_into('<III', data, 1048, 0x1040, 0x1042, 0x2048)
    struct.pack_into('<II', data, 152 + 112 + 24, 0x2000, 36)
    data[576:578] = b'\x0f\x0b'
    data[1096:1100] = b'\x01\0\0\0'
    image.write_bytes(data)
    atomic_json(review / 'request.json', {'input_sha256': sha256(image), 'targets': [0x1000, 0x1020, 0x1040]})
    bootstrap = args.workspace / 'scripts/isolation_bootstrap.py'
    packages = args.toolkit / '_runtime/python/capstone'
    require(packages.is_dir(), 'pinned Capstone package is missing')
    with strict_command(image, review, bootstrap, '/review/tests/test_batch_plan.py') as invocation:
        success(run(invocation, destination, 'unit', 30))
    with strict_command(image, review, bootstrap, '/review/tools/prepare_startup_batch.py',
                        packages=packages) as invocation:
        success(run(invocation, destination, 'prepare', 30))
    prepared = last_json(destination / 'prepare.stdout.log')
    require(prepared['selected'] == 3 and not prepared['held'], 'authored batch not admitted')
    snapshot, plan = destination / 'snapshot.bin', destination / 'plan.tsv'
    snapshot.write_bytes(base64.b64decode(prepared['snapshot_base64'], validate=True))
    plan.write_text(prepared['plan'], encoding='ascii', newline='\n')
    targets = parse(prepared['plan'], snapshot.read_bytes())
    require(len(targets) == 3 and prepared['snapshot_bytes'] == 18, 'authored snapshot changed')
    for label, omission in (('guards', None), ('script-omission', 'script'), ('plan-omission', 'plan')):
        with command(ROOT, args.toolkit, snapshot, plan, destination / label,
                     destination / (label + '-cache'), args.bridge, self_check=True,
                     omission=omission) as (invocation, _):
            receipt = run(invocation, destination, label, 30, fd_limit=512, file_limit=256 * 1024**2)
        guards = last_json(destination / receipt['stdout'])['ghidra_guards']
        if omission is None:
            success(receipt)
            require(len(guards) == 38 and all(guards.values()), 'batch guard coverage changed')
        else:
            key = 'script_read_only' if omission == 'script' else 'batch_plan_read_only'
            require(receipt['returncode'] != 0 and guards[key] is False,
                    'writable omission did not fail at the expected guard')
    cache = destination / 'analysis-cache'
    for label in ('analysis', 'reuse'):
        with command(ROOT, args.toolkit, snapshot, plan, destination / label, cache,
                     args.bridge) as (invocation, identity):
            receipt = run(invocation, destination, label, 240, fd_limit=512, file_limit=256 * 1024**2)
        success(receipt)
        completed = json.loads((destination / label / 'batch.json').read_text())
        require(completed['completed'] and completed['targets'] == 3
                and completed['no_wx_maps'] and not completed['game_code_executed'],
                'authored batch receipt is incomplete')
        for index in range(3):
            require((destination / label / f'target-{index:02d}.c').stat().st_size > 0,
                    'missing authored decompilation')
        caller = (destination / label / 'target-00.c').read_text()
        require('if (' in caller and 'startup_candidate_1(' in caller,
                'authored direct call/branch evidence missing')
        atomic_json(cache / 'batch-import.json', identity)
    # Python admission accepts both plans; independent Ghidra decoding must reject them.
    for label, corrupt in (
            ('boundary-control', prepared['plan'].replace('I\t140001000\t2\tnormal',
                                                        'I\t140001000\t1\tnormal')),
            ('flow-control', prepared['plan'].replace('I\t140001000\t2\tnormal',
                                                    'I\t140001000\t2\treturn'))):
        control = destination / (label + '.tsv')
        control.write_text(corrupt, encoding='ascii', newline='\n')
        parse(corrupt, snapshot.read_bytes())
        with command(ROOT, args.toolkit, snapshot, control, destination / label,
                     destination / (label + '-cache'), args.bridge) as (invocation, _):
            receipt = run(invocation, destination, label, 240, fd_limit=512, file_limit=256 * 1024**2)
        require(not (destination / label / 'batch.json').exists()
                and not list((destination / label).glob('target-*.c')),
                'independent decode control unexpectedly produced source')
        require('Independent instruction ' in (destination / receipt['stdout']).read_text()
                and 'mismatch' in (destination / receipt['stdout']).read_text(),
                'control did not fail at the expected decode comparison')
    require(all(sha256(ROOT / name) == value for name, value in pins.items())
            and sha256(args.bridge) == args.bridge_sha256, 'qualified source/artifact changed')
    atomic_json(destination / 'qualified.json', {'passed': True, 'authored_targets': 3,
                'guards': 38, 'cache_reuse': True, 'decode_controls': 2,
                'original_game_input_used': False, 'source_pins': pins})
    print(json.dumps({'qualified': True, 'guards': 38, 'authored_targets': 3}))


if __name__ == '__main__':
    main()
