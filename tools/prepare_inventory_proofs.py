"""Collect accepted body evidence without running analysis or original code."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tools'))
from autonomy.records import read_json, require, sha256
from run_region_accounting import function_claims


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, required=True)
    parser.add_argument('--body-attempt', type=Path, action='append', required=True)
    parser.add_argument('--contract', type=Path, action='append', default=[])
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    claims = function_claims(args.project.resolve(strict=True), args.body_attempt)
    bodies = {}
    for attempt in args.body_attempt:
        report = read_json(attempt / 'exports/report.json', 8 * 1024**2)
        module = read_json(attempt / 'core.json')['module']
        accepted = {item['rva']: item for item in claims[report['input_sha256']]}
        cohort = bodies.setdefault(module, {})
        for function in report['functions']:
            if function['accepted_body']:
                proof = dict(accepted[function['rva']])
                proof['input_sha256'] = report['input_sha256']
                proof['instructions'] = [{'rva': item['rva'], 'size': item['size']} for item in function['instructions']]
                require(proof['normal_flow_closed'] and function['control_flow_closed'], 'proof closure missing')
                previous = cohort.get(proof['rva'])
                require(previous is None or previous == proof, 'conflicting repeated proof')
                cohort[proof['rva']] = proof
    contracts = {path.name: {'sha256': sha256(path), 'record': read_json(path, 4 * 1024**2)} for path in args.contract}
    require(not args.output.exists(), 'proof output must be fresh')
    output = {'schema': 1, 'proven_bodies': {module: list(values.values()) for module, values in bodies.items()},
              'static_contracts': contracts, 'target_code_executed': False}
    args.output.write_text(json.dumps(output, indent=2) + '\n')
    print(json.dumps({'verified_body_claims': sum(len(values) for values in bodies.values()),
                      'static_contract_records': len(contracts), 'target_code_executed': False}))


if __name__ == '__main__':
    main()
