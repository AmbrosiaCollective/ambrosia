"""Export a verified focused checkpoint as a new cold-cache context origin.

No Java, target or recovered code is executed. Original receipts/generations
are read and hashed, then copied into a fresh private context snapshot.
"""
import argparse
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from autonomy.focused import SOURCES as FOCUS_SOURCES
from autonomy.records import atomic_json, read_json, regular, require, sha256
from autonomy.whole_module import digest_object, persistent_tree


def receipt_generation(root, receipt):
    receipt = regular(receipt, 2 * 1024**2)
    require(receipt.is_relative_to(root / 'work/private') and receipt.name == 'saved-generation.json',
            'snapshot needs a private saved-generation receipt')
    require(receipt.parent.parent.name == 'attempts', 'snapshot origin layout invalid')
    state = receipt.parents[2]
    saved = read_json(receipt)
    generation = (state / saved['generation']).resolve(strict=True)
    require(generation.is_relative_to(state / 'generations') and (generation / 'projects/Recovery.gpr').is_file(),
            'snapshot generation escapes origin or lacks project')
    require(persistent_tree(generation) == saved['saved_tree'], 'snapshot origin tree changed')
    core = read_json(receipt.parent / 'core.json')
    require(digest_object(core) == saved['core_sha256'], 'snapshot origin core differs')
    require(read_json(receipt.parent / 'result.json')['accepted'], 'snapshot origin not accepted')
    require(core.get('sources'), 'snapshot source receipt missing')
    for name, digest in core['sources'].items():
        path = root / name
        require(not Path(name).is_absolute() and Path(name).parts[0] in
                ('autonomy', 'tools', 'ghidra_whole_scripts', 'ghidra_focus_scripts')
                and path.resolve().is_relative_to(root), 'snapshot source path escapes reviewed folders')
        require(sha256(path) == digest, 'snapshot origin sources changed')
    return receipt, saved, core, generation


def export_snapshot(root, base_receipt, focused_receipt, destination):
    base_path, base_saved, base_core, base_generation = receipt_generation(root, base_receipt)
    focus_path, focus_saved, focus_core, focus_generation = receipt_generation(root, focused_receipt)
    require(set(FOCUS_SOURCES) <= focus_core['sources'].keys(), 'snapshot lacks focused source identity')
    require(focus_core['origin_sha256'] == sha256(base_path), 'focused checkpoint has another base')
    require(focus_core['toolchain_sha256'] == base_core['toolchain'] and focus_core['bridge_sha256'] == base_core['bridge'],
            'snapshot toolchain/adapter lineage differs')
    report_path = focus_path.parent / 'exports/report.json'
    report = read_json(report_path, 8 * 1024**2)
    artifacts = read_json(focus_path.parent / 'artifact-hashes.json')
    require(sha256(report_path) == artifacts['report.json']['sha256'], 'snapshot focus report changed')
    require(report['inspection_complete'] is True and report['target_code_executed'] is False
            and report['full_autoanalysis_run'] is False and report['no_wx_maps'] is True,
            'snapshot focus report is not qualified')
    accepted = [item['rva'] for item in report['functions'] if item['accepted_body'] and item.get('control_flow_closed')]
    require(len(accepted) == report['accepted_bodies'] == focus_saved['accepted_bodies'] and accepted,
            'snapshot accepted-body ledger differs')
    destination = Path(destination)
    require(destination.is_relative_to(root / 'work/private') and not destination.exists(), 'fresh private snapshot needed')
    require(shutil.disk_usage(destination.parent).free >= 16 * 1024**3, 'snapshot free-space floor not met')
    destination.mkdir(mode=0o700)
    attempt = destination / 'attempts' / 'context'
    generation = destination / 'generations' / 'context'
    attempt.mkdir(mode=0o700, parents=True)
    generation.mkdir(mode=0o700, parents=True)
    shutil.copytree(focus_generation / 'projects', generation / 'projects')
    # Program data/types live in the copied project. Fresh tooling caches prevent
    # stale compiled scripts and make this an explicit source-bound handoff.
    (generation / 'settings').mkdir(mode=0o700)
    (generation / 'cache').mkdir(mode=0o700)
    sources = dict(base_core['sources'])
    sources.update(focus_core['sources'])
    sources['tools/snapshot_focus_origin.py'] = sha256(root / 'tools/snapshot_focus_origin.py')
    core = dict(base_core)
    core.update({'sources': sources, 'analysis': 'verified focused context snapshot; no analysis performed by export',
                 'snapshot_base_sha256': sha256(base_path), 'snapshot_focused_sha256': sha256(focus_path),
                 'cold_tooling_cache': True})
    modules = {name: {'input_sha256': value['input_sha256'], 'context_verified': True,
                      'focused_body_rvas': list(value.get('focused_body_rvas', []))}
               for name, value in base_saved['modules'].items()}
    module = focus_core['module']
    require(module in modules, 'focused module absent from base')
    modules[module]['focused_body_rvas'] = sorted(set(modules[module]['focused_body_rvas']) | set(accepted))
    copied = persistent_tree(generation)
    require({name: value for name, value in copied.items() if name.startswith('projects/')} ==
            {name: value for name, value in focus_saved['saved_tree'].items() if name.startswith('projects/')},
            'copied focused project bytes differ')
    saved = {'schema': 1, 'core_sha256': digest_object(core), 'generation': 'generations/context',
             'saved_tree': persistent_tree(generation), 'modules': modules,
             'context_snapshot_only': True, 'origin_analysis_completion_claimed': False}
    require(persistent_tree(base_generation) == base_saved['saved_tree']
            and persistent_tree(focus_generation) == focus_saved['saved_tree'], 'snapshot origins changed during copy')
    result = {'accepted': True, 'context_snapshot_only': True, 'module_count': len(modules),
              'focused_bodies_retained': len(modules[module]['focused_body_rvas']), 'target_code_executed': False}
    atomic_json(attempt / 'core.json', core)
    atomic_json(attempt / 'saved-generation.json', saved)
    atomic_json(attempt / 'result.json', result)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--base', type=Path, required=True)
    parser.add_argument('--focused', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    import json
    result = export_snapshot(ROOT, args.base.resolve(strict=True), args.focused.resolve(strict=True), args.output.resolve())
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
