"""Run fixed region accounting in the unchanged strict sandbox, returning data."""
import argparse
import json
from pathlib import Path
import re
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from autonomy.processes import last_json, run
from autonomy.records import read_json, regular, require, sha256
from autonomy.strict import command
from autonomy.whole_module import digest_object, persistent_tree

STAGES = {
    'regions': {'entry': 'region_accounting.py', 'directory': 'regions',
                'flag': 'region_accounting_complete', 'prefix': 'regions'},
    'metadata': {'entry': 'metadata_graph.py', 'directory': 'graph',
                 'flag': 'metadata_graph_complete', 'prefix': 'graph'},
}


def function_claims(project, attempts):
    claims = {}
    for attempt_path in attempts:
        attempt = Path(attempt_path).resolve(strict=True)
        require(attempt.is_relative_to(project / 'work/private') and attempt.parent.name == 'attempts',
                'body claim must use private accepted attempt')
        result = read_json(attempt / 'result.json')
        require(result['accepted'] and result['target_code_executed'] is False, 'body claim stage not accepted')
        saved = read_json(attempt / 'saved-generation.json')
        core = read_json(attempt / 'core.json')
        require(digest_object(core) == saved['core_sha256'], 'body claim core changed')
        state = attempt.parents[1]
        generation = (state / saved['generation']).resolve(strict=True)
        require(generation.is_relative_to(state / 'generations') and
                persistent_tree(generation) == saved['saved_tree'], 'body claim database changed')
        require(all(sha256(project / name) == digest for name, digest in core['sources'].items()),
                'body claim source differs')
        report_path = attempt / 'exports/report.json'
        artifacts = read_json(attempt / 'artifact-hashes.json')
        require(sha256(report_path) == artifacts['report.json']['sha256'], 'body claim report changed')
        report = read_json(report_path, 8 * 1024**2)
        require(report['inspection_complete'] and not report['target_code_executed'] and
                report['no_wx_maps'] and not report['full_autoanalysis_run'], 'body claim flags invalid')
        image = report['input_sha256']
        accepted = [item for item in report['functions'] if item['accepted_body']]
        require(len(accepted) == report['accepted_bodies'] == saved['accepted_bodies'], 'body claim count differs')
        cohort = claims.setdefault(image, {})
        for function in accepted:
            require(function['control_flow_closed'] and
                    function['planned_body'] == function['ghidra_computed_body'], 'body claim agreement missing')
            value = {'rva': function['rva'], 'ranges': function['ghidra_computed_body'],
                     'normal_flow_closed': True, 'report_sha256': sha256(report_path)}
            old = cohort.get(function['rva'])
            require(old is None or old['ranges'] == value['ranges'], 'conflicting body ownership claim')
            cohort[function['rva']] = value
    return {image: list(cohort.values()) for image, cohort in claims.items()}


def returned_data(invocation, receipt, output, stage):
    require(receipt['returncode'] == 0 and receipt['stop_reason'] is None, 'isolated region accounting failed')
    result = last_json(output / 'account.stdout.log')
    require(result[stage['flag']] and not result['target_executed'], 'region result flags differ')
    positions = [index for index, value in enumerate(invocation)
                 if index >= 2 and value == '/work/tmp' and invocation[index - 2] == '--bind']
    require(len(positions) == 1, 'strict temporary mount differs')
    source = Path(invocation[positions[0] - 1]) / stage['directory']
    require(source.is_dir() and not source.is_symlink(), 'region return directory missing')
    artifacts = result['artifacts']
    require(1 <= len(artifacts) <= 129 and 'summary.json' in artifacts, 'region return count differs')
    require(set(path.name for path in source.iterdir()) == set(artifacts), 'unrecorded region return entry')
    total = 0
    for name, identity in artifacts.items():
        require(name == 'summary.json' or re.fullmatch(stage['prefix'] + r'-\d{3}\.jsonl', name), 'unsafe region artifact name')
        path = regular(source / name, 8 * 1024**2)
        require(path.parent == source and path.stat().st_nlink == 1, 'region output aliases another file')
        require(path.stat().st_size == identity['bytes'] and sha256(path) == identity['sha256'],
                'region output hash or size differs')
        total += identity['bytes']
    require(total <= 256 * 1024**2, 'region return aggregate exceeds bound')
    shutil.copytree(source, output / stage['directory'])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, required=True)
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--body-attempt', action='append', type=Path, default=[])
    parser.add_argument('--stage', choices=tuple(STAGES), default='regions')
    args = parser.parse_args()
    project = args.project.resolve(strict=True)
    workspace = args.workspace.resolve(strict=True)
    bundle_path = regular(args.bundle, 4 * 1024**2)
    bundle_digest = sha256(bundle_path)
    bundle = read_json(bundle_path, 4 * 1024**2)
    require(bundle['schema'] == 1 and 1 <= len(bundle['modules']) <= 64, 'invalid region bundle')
    output = args.output.resolve()
    require(not output.exists(), 'region output must be fresh')
    output.mkdir(mode=0o700, parents=True)
    claims = function_claims(project, args.body_attempt)
    stage = STAGES[args.stage]
    reviewed = {path.relative_to(ROOT).as_posix(): sha256(path)
                for folder in ('tools', 'autonomy') for path in (ROOT / folder).glob('*.py')}
    review = output / 'review'
    (review / 'tools').mkdir(mode=0o700, parents=True)
    for name in (stage['entry'], 'pe_inventory.py', 'phase2_census.py', 'pe_startup.py',
                 'llvm_decode.py', 'phase0_inventory.py'):
        shutil.copyfile(ROOT / 'tools' / name, review / 'tools' / name)
        require(sha256(review / 'tools' / name) == reviewed['tools/' + name], 'review copy source differs')
    bootstrap = regular(workspace / 'scripts/isolation_bootstrap.py', 64 * 1024)
    bootstrap_digest = sha256(bootstrap)
    names = set()
    summaries = []
    for module in bundle['modules']:
        name = module['name']
        require(isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9_.-]+', name) and name.lower() not in names,
                'invalid or duplicate module name')
        names.add(name.lower())
        image = regular(module['path'], 256 * 1024**2)
        require(image.stat().st_nlink == 1 and image.stat().st_size == module['bytes'] and
                sha256(image) == module['sha256'], 'region module input differs')
        request = {'schema': 1, 'module': name, 'input_sha256': module['sha256'],
                   'verified_functions': claims.get(module['sha256'], []),
                   'constructor_tables': module.get('constructor_tables', [])}
        request_name = 'region-request-' + name + '.json'
        request_path = review / request_name
        require(not request_path.exists(), 'region request already exists')
        request_path.write_text(json.dumps(request, indent=2) + '\n')
        require(request_path.stat().st_size <= 1024**2, 'region request exceeds bound')
        request_digest = sha256(request_path)
        module_output = output / name
        module_output.mkdir(mode=0o700)
        with command(image, review, bootstrap, '/review/tools/' + stage['entry'],
                     arguments=('/review/' + request_name,)) as invocation:
            receipt = run(invocation, module_output, 'account', 60, rss_limit=512 * 1024**2)
            result = returned_data(invocation, receipt, module_output, stage)
        require(sha256(image) == module['sha256'] and sha256(bootstrap) == bootstrap_digest and
                all(sha256(ROOT / name) == digest for name, digest in reviewed.items()),
                'region source/input changed')
        require(sha256(bundle_path) == bundle_digest, 'region bundle changed')
        require(sha256(request_path) == request_digest, 'region request changed')
        (module_output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        summaries.append({'module': name, 'input_sha256': module['sha256'], 'request_sha256': sha256(request_path),
                          'result_sha256': sha256(module_output / 'result.json'),
                          'summary_sha256': sha256(module_output / stage['directory'] / 'summary.json')})
        print(name, 'accounted', flush=True)
    final = {'accounting_complete': True, 'stage': args.stage, 'modules': summaries, 'sources': reviewed,
             'bootstrap_sha256': bootstrap_digest, 'bundle_sha256': bundle_digest,
             'new_profile_capabilities': False, 'target_executed': False,
             'semantic_recovery_complete': False}
    (output / 'completion.json').write_text(json.dumps(final, indent=2) + '\n')


if __name__ == '__main__':
    main()
