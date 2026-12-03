"""Verify historical project data for read-only inventory, never resumed analysis."""
from pathlib import Path

from autonomy.focused import verified_origin
from autonomy.records import read_json, regular, require, sha256
from autonomy.whole_module import digest_object, persistent_tree


def read_inventory_origin(project, receipt, historical_sources=None):
    if historical_sources is None:
        saved, core, generation = verified_origin(project, receipt)
        return saved, core, generation, {'mode': 'current_sources_verified', 'historical_sources': {}}
    history = Path(historical_sources).resolve(strict=True)
    require(history.is_dir() and history.stat().st_mode & 0o077 == 0, 'historical source directory must be private')
    receipt = regular(receipt, 2 * 1024**2)
    require(receipt.is_relative_to(project / 'work/private') and receipt.name == 'saved-generation.json'
            and receipt.parent.parent.name == 'attempts', 'historical inventory receipt layout invalid')
    state = receipt.parents[2]
    saved = read_json(receipt)
    core = read_json(receipt.parent / 'core.json')
    require(digest_object(core) == saved['core_sha256'], 'historical inventory core changed')
    require(read_json(receipt.parent / 'result.json')['accepted'], 'historical inventory origin not accepted')
    generation = (state / saved['generation']).resolve(strict=True)
    require(generation.is_relative_to(state / 'generations') and (generation / 'projects/Recovery.gpr').is_file(),
            'historical inventory generation escapes state')
    require(persistent_tree(generation) == saved['saved_tree'], 'historical inventory project changed')
    require(core.get('sources'), 'historical source identities missing')
    identities = {}
    for name, expected in core['sources'].items():
        relative = Path(name)
        require(not relative.is_absolute() and relative.parts[0] in ('autonomy', 'tools', 'ghidra_whole_scripts',
                                                                    'ghidra_focus_scripts'),
                'historical source key outside reviewed folders')
        source = (history / relative).resolve(strict=True)
        require(source.is_relative_to(history), 'historical source escapes snapshot')
        source = regular(source, 2 * 1024**2)
        require(sha256(source) == expected, 'historical source fingerprint differs')
        identities[name] = {'path': str(source), 'sha256': expected}
    lineage = {'mode': 'historical_sources_verified_for_read_only_data_inventory',
               'historical_sources': identities, 'historical_code_executed': False,
               'resumed_analysis_qualified': False}
    return saved, core, generation, lineage
