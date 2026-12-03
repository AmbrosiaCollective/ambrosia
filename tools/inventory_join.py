"""Join immutable inventory recordsets; unknown source semantics stay explicit."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).parent))
from phase2_census import Shards


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while block := stream.read(1024**2):
            digest.update(block)
    return digest.hexdigest()


class Inputs:
    def __init__(self, manifest):
        self.manifest = manifest
        self.paths = {}
        for role, dataset in manifest['datasets'].items():
            require(re.fullmatch(r'[a-z_]+', role), 'unsafe dataset role')
            root = Path('/src') / role
            require(os.statvfs(root).f_flag & os.ST_RDONLY, 'inventory dataset is writable')
            for name, identity in dataset['files'].items():
                relative = Path(name)
                require(not relative.is_absolute() and '..' not in relative.parts, 'dataset path escapes root')
                path = (root / relative).resolve(strict=True)
                require(path.is_relative_to(root) and path.is_file() and not path.is_symlink(), 'invalid dataset file')
                require(path.stat().st_nlink == 1 and path.stat().st_size == identity['bytes'] <= 8 * 1024**2,
                        'unbounded or aliased dataset file')
                require(sha(path) == identity['sha256'], 'dataset identity differs')
                self.paths[role, name] = path

    def read(self, role, name):
        return json.loads(self.paths[role, name].read_text())

    def rows(self, role, directory, names):
        for name in names:
            require(re.fullmatch(r'[A-Za-z0-9_.-]+\.jsonl', name), 'unsafe record shard name')
            path = self.paths[role, directory + '/' + name]
            with path.open() as stream:
                for line in stream:
                    require(len(line.encode()) <= 65536, 'inventory record exceeds bound')
                    yield json.loads(line)


def normalize_ranges(function):
    return [{'begin': row['begin_rva'], 'end': row['last_rva'] + 1} for row in function['body_ranges']]


def resolve_binding(binding, exports):
    library = binding['library'].casefold()
    candidates = exports.get(library)
    if candidates is None:
        return 'provider_not_in_available_module_set', None
    key = ('name', binding['name']) if 'name' in binding else ('ordinal', binding['ordinal'])
    target = candidates.get(key)
    if target is None:
        return 'available_provider_missing_declared_export', None
    if 'forwarder' in target:
        return 'available_provider_forwarded_export_unresolved', target
    return 'declared_local_export_match_semantics_unverified', target


def join_module(inputs, module, proofs, output):
    name = module['name']
    image_sha = module['input_sha256']
    region = inputs.read('regions', name + '/regions/summary.json')
    metadata = inputs.read('metadata', name + '/graph/summary.json')
    database_role = module['database_role']
    database = inputs.read(database_role, name + '/report.json')
    require(all(record['input_sha256'] == image_sha for record in (region, metadata, database)),
            'module views have different original images')
    require(database['database_inventory_complete'] and database['mapped_reference_sources_enumerated'] and
            not database['target_code_executed'], 'database inventory not qualified')
    expected = module.get('baseline_expected_coverage')
    if expected is not None:
        require(database['record_counts'].get('function', 0) >= expected['functions'] and
                database['record_counts'].get('instruction', 0) >= expected['instructions'] and
                database['record_counts'].get('data', 0) >= expected['defined_data_items'],
                'selected database view regresses census-pinned analysis coverage')
    require(sum(region['file_disposition_bytes'].values()) == module['input_bytes'], 'physical file accounting differs')
    expected_sections = sum(row['bytes'] for row in region['sections'])
    require(sum(region['section_disposition_bytes'].values()) == expected_sections, 'section accounting differs')
    counters = Counter()
    instruction_count = 0
    for proof in proofs.values():
        require(proof['normal_flow_closed'] is True and proof['input_sha256'] == image_sha,
                'body proof lacks closure or original-image identity')
        require(re.fullmatch(r'[0-9a-f]{64}', proof['report_sha256']), 'body proof report identity missing')
        instruction_count += len(proof['instructions'])
        require(all(any(part['begin'] <= item['rva'] and item['rva'] + item['size'] <= part['end']
                        for part in proof['ranges']) for item in proof['instructions']),
                'body proof instruction escapes range')
    baseline_entries = set()
    unwind = {}
    if module.get('baseline'):
        baseline = inputs.read('baseline', name + '/summary.json')
        require(baseline['input_sha256'] == image_sha, 'baseline input differs')
        for row in inputs.rows('baseline', name, baseline['candidate_files']):
            if row['kind'] == 'ghidra_function':
                baseline_entries.add(row['rva'])
            elif row['kind'] == 'unwind_candidate':
                unwind[row['begin']] = row['end']
        require(len(baseline_entries) == baseline['ghidra']['records'] and
                len(unwind) == baseline['unwind'].get('ranges', 0), 'baseline candidate accounting differs')
    bindings = []
    exports = {}
    import_slots = set()
    code_targets = set()
    metadata_kinds = Counter()
    for row in inputs.rows('metadata', name + '/graph', metadata['shards']):
        metadata_kinds[row['kind']] += 1
        if row['kind'] in ('normal_import_binding', 'delay_import_binding'):
            bindings.append(row)
            if 'source_rva' in row:
                import_slots.add(row['source_rva'])
        elif row['kind'] == 'export_binding':
            exports['ordinal', row['ordinal']] = row
            for alias in row['names']:
                exports['name', alias] = row
        elif row['kind'] == 'relocation_site' and row.get('target_kind') == 'executable_address_candidate':
            code_targets.add(row['target_rva'])
    require(sum(metadata_kinds.values()) == metadata['rows'], 'metadata row accounting differs')
    require(metadata_kinds['relocation_site'] == metadata['counts'].get('relocation_sites', 0), 'relocation count differs')
    functions = set()
    verified = set()
    types = {}
    fields = {}
    record_counts = Counter()
    proof_instructions = {row['rva']: row['size'] for proof in proofs.values() for row in proof['instructions']}
    require(len(proof_instructions) == instruction_count, 'body proofs share instruction ownership')
    proof_instruction_matches = set()
    catalog = Shards(output, 'nodes')
    code_bytes = 0
    data_bytes = 0
    for row in inputs.rows(database_role, name, database['shards']):
        kind = row['kind']
        record_counts[kind] += 1
        if kind == 'function':
            rva = row['entry_rva']
            require(rva not in functions, 'duplicate database function entry')
            functions.add(rva)
            proof = proofs.get(rva)
            if proof:
                require(normalize_ranges(row) == proof['ranges'], 'verified body differs in selected database view')
                verified.add(rva)
            prototype = row['prototype']
            counters['prototype_contains_undefined' if 'undefined' in prototype else 'prototype_without_undefined_spelling'] += 1
            counters['database_single_address_body' if row['body_bytes'] == 1 else 'database_multiple_address_body'] += 1
            catalog.add({'kind': 'function_candidate', 'rva': rva,
                         'boundary_status': 'normal_flow_verified' if proof else 'database_body_unverified',
                         'database_body_bytes': row['body_bytes'], 'unwind_start': rva in unwind,
                         'signature_semantics_verified': False})
        elif kind == 'instruction':
            rva = row['address_rva']
            code_bytes += row['length']
            if rva in proof_instructions:
                require(row['length'] == proof_instructions[rva], 'verified instruction boundary differs')
                proof_instruction_matches.add(rva)
            if row['computed']:
                counters['observed_computed_instructions'] += 1
                if 'CALL' in row['flow']:
                    counters['observed_computed_calls_runtime_targets_unverified'] += 1
        elif kind == 'data':
            data_bytes += row['length']
        elif kind == 'reference':
            counters['reference_source_' + row['source_kind']] += 1
            if 'CALL' in row['reference_type']:
                counters['observed_call_reference_records'] += 1
                target = row.get('target_rva')
                if target in functions:
                    counters['call_reference_to_database_candidate'] += 1
                elif target in import_slots:
                    counters['call_reference_to_declared_import_slot'] += 1
                else:
                    counters['call_reference_target_not_classified_as_function_or_import'] += 1
        elif kind == 'type':
            types[row['path']] = row
        elif kind == 'type_field':
            fields.setdefault(row['owner'], []).append(row)
    catalog.close()
    require(dict(record_counts) == database['record_counts'] and sum(record_counts.values()) == database['rows'],
            'database record counts differ')
    require(code_bytes == database['instruction_bytes'] and data_bytes == database['defined_data_bytes'],
            'database byte coverage differs')
    require(verified == set(proofs) and proof_instruction_matches == set(proof_instructions),
            'verified body/instruction evidence missing from selected view')
    # Alternative mappings are retained as a separate view, never silently merged
    # into type or body definitions from the selected analysis generation.
    alternative = set()
    if database_role != 'database' and name + '/report.json' in inputs.manifest['datasets']['database']['files']:
        other = inputs.read('database', name + '/report.json')
        require(other['input_sha256'] == image_sha, 'alternative database image differs')
        for row in inputs.rows('database', name, other['shards']):
            if row['kind'] == 'function':
                alternative.add(row['entry_rva'])
    unverified_starts = (baseline_entries | alternative | set(unwind)) - functions
    remaining = Shards(output, 'additional-candidates')
    for rva in sorted(unverified_starts):
        remaining.add({'kind': 'candidate_start_without_selected_database_function', 'rva': rva,
                       'baseline_function_record': rva in baseline_entries,
                       'alternative_view_function_record': rva in alternative,
                       'unwind_range_start': rva in unwind, 'semantic_function_identity_verified': False})
    known_starts = functions | unverified_starts
    unowned_pointer_targets = code_targets - known_starts
    for rva in sorted(unowned_pointer_targets):
        remaining.add({'kind': 'relocated_code_address_not_proven_function_entry', 'rva': rva})
    remaining.close()
    conflicts = []
    for path, components in fields.items():
        if 'THUNK' in path and any(field['name'] == 'AddressOfIndex' for field in components):
            shape = sorted((field['offset'], field['length']) for field in components)
            if shape == [(0, 8), (8, 8), (16, 8), (24, 8), (32, 4), (36, 4)]:
                conflicts.append({'database_type': path, 'disposition': 'TLS-directory field shape with thunk-like name',
                                  'database_name_semantics_verified': False})
    summary = {'module': name, 'input_sha256': image_sha, 'selected_database_role': database_role,
               'database_record_counts': dict(record_counts), 'database_instruction_bytes': code_bytes,
               'database_defined_data_bytes': data_bytes, 'database_function_records': len(functions),
               'baseline_function_records': len(baseline_entries), 'unwind_start_records': len(unwind),
               'all_view_function_record_union': len(functions | baseline_entries | alternative),
               'all_function_or_unwind_start_candidates': len(known_starts),
               'normal_flow_verified_bodies': len(verified),
               'function_or_range_start_candidates_without_boundary_proof': len(known_starts - verified),
               'relocated_code_address_candidates_without_entry_identity': len(unowned_pointer_targets),
               'distinct_relocated_code_targets': len(code_targets),
               'observed_graph_counts': dict(counters), 'metadata_counts': metadata['counts'],
               'section_disposition_bytes': region['section_disposition_bytes'],
               'type_name_conflicts': conflicts,
               'original_source_variable_count': None, 'original_semantic_function_total': None,
               'unseen_runtime_edge_total': None, 'full_code_or_type_recovery_claimed': False,
               'node_shards': catalog.files, 'additional_candidate_shards': remaining.files}
    (output / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
    return summary, bindings, exports


def main():
    require(os.statvfs(Path(__file__)).f_flag & os.ST_RDONLY, 'join source is writable')
    manifest_path = Path(sys.argv[1])
    require(os.statvfs(manifest_path).f_flag & os.ST_RDONLY, 'join manifest is writable')
    manifest = json.loads(manifest_path.read_text())
    require(manifest['schema'] == 1 and 1 <= len(manifest['modules']) <= 64, 'invalid join module count')
    inputs = Inputs(manifest)
    output = Path(sys.argv[2])
    output.mkdir(mode=0o700)
    summaries = []
    bindings = []
    providers = {}
    for module in manifest['modules']:
        name = module['name']
        require(re.fullmatch(r'[A-Za-z0-9_.-]+', name), 'unsafe join module name')
        directory = output / name
        directory.mkdir(mode=0o700)
        proofs = {proof['rva']: proof for proof in manifest.get('proven_bodies', {}).get(name, [])}
        summary, module_bindings, exports = join_module(inputs, module, proofs, directory)
        summaries.append(summary)
        bindings.extend({'source_module': name, **binding} for binding in module_bindings)
        providers[name.casefold()] = exports
    edges = Shards(output, 'module-bindings')
    dispositions = Counter()
    for binding in bindings:
        disposition, target = resolve_binding(binding, providers)
        dispositions[disposition] += 1
        edges.add({**binding, 'provider_disposition': disposition, 'matching_export': target,
                   'runtime_binding_or_behavior_verified': False})
    edges.close()
    graph = {'schema': 1, 'region_and_graph_accounting_complete': True,
             'module_scoped_rva_identity': True, 'type_identity_includes_module_and_database_view': True,
             'recordsets': manifest['datasets'], 'modules': summaries,
             'binding_dispositions': dict(dispositions), 'binding_shards': edges.files,
             'static_contracts': manifest.get('static_contracts', {}),
             'all_runtime_edges_or_source_semantics_recovered': False,
             'target_code_executed': False}
    (output / 'graph.json').write_text(json.dumps(graph, indent=2) + '\n')
    artifacts = {path.relative_to(output).as_posix(): {'bytes': path.stat().st_size, 'sha256': sha(path)}
                 for path in output.rglob('*') if path.is_file()}
    require(sum(item['bytes'] for item in artifacts.values()) <= 256 * 1024**2, 'joined return exceeds bound')
    (output / 'artifacts.json').write_text(json.dumps(artifacts, indent=2) + '\n')
    print(json.dumps({'join_complete': True, 'modules': len(summaries), 'target_executed': False}))


if __name__ == '__main__':
    main()
