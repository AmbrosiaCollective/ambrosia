"""Enumerate PE metadata relationships as evidence, never as executed calls."""
from bisect import bisect_right
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).parent))
from pe_inventory import InvalidImage, fingerprint, open_image
from pe_startup import callback_table, directory, import_slots, startup_roots
from phase0_inventory import exports, imports
from phase2_census import Shards, unwind_detail


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def location(image, rva):
    matches = [(index, section) for index, section in enumerate(image.sections)
               if section.rva <= rva < section.rva + max(section.virtual_size, section.raw_size)]
    if not matches:
        return {'storage': 'image_gap_or_outside_sections'}
    require(len(matches) == 1, 'ambiguous pointer section')
    index, section = matches[0]
    return {'section': index, 'storage': 'file_backed' if rva < section.rva + section.raw_size else 'zero_fill',
            'executable': section.executable, 'writable': bool(section.flags & 0x80000000)}


def relocation_sites(image):
    begin, size = directory(image, 5)
    require(size <= 32 * 1024**2, 'relocation directory exceeds bound')
    cursor = 0
    count = 0
    while cursor < size:
        page, block_size = struct.unpack('<II', image.read_rva(begin + cursor, 8))
        require(8 <= block_size <= size - cursor and block_size % 2 == 0, 'invalid relocation block')
        block = image.read_rva(begin + cursor + 8, block_size - 8)
        for entry, in struct.iter_unpack('<H', block):
            kind = entry >> 12
            count += 1
            require(count <= 2000000, 'relocation record bound exceeded')
            yield kind, page + (entry & 0xfff)
        cursor += block_size
    require(cursor == size, 'relocation block accounting mismatch')


def inspect(image, request, output):
    rows = Shards(output, 'graph')
    counts = Counter()
    reloc_types = Counter()
    target_kinds = Counter()
    ranges = image.functions() if image.exception_size else []
    starts = [item.begin for item in ranges]
    maximum_ends = []
    largest_end = 0
    for item in ranges:
        largest_end = max(largest_end, item.end)
        maximum_ends.append(largest_end)
    for slot, symbol in import_slots(image).items():
        rows.add({'kind': 'normal_import_binding', 'source_rva': slot, **symbol,
                  'executed_call_proven': False, 'signature_verified': False})
        counts['normal_import_bindings'] += 1
    for index, symbol in enumerate(imports(image, delayed=True)):
        rows.add({'kind': 'delay_import_binding', 'binding_index': index, **symbol,
                  'iat_slot_exported': False, 'executed_call_proven': False, 'signature_verified': False})
        counts['delay_import_bindings'] += 1
    for symbol in exports(image):
        rows.add({'kind': 'export_binding', **symbol, 'target_storage': location(image, symbol['rva']),
                  'signature_verified': False, 'semantic_source_name_verified': False})
        counts['export_bindings'] += 1
    for root in startup_roots(image):
        rows.add({'kind': 'declared_startup_root', 'root_kind': root['kind'], 'target_rva': root['rva'],
                  'runtime_reachability_verified': False})
        counts['declared_startup_roots'] += 1
    tables = request.get('constructor_tables', [])
    require(len(tables) <= 16, 'too many annotated tables')
    for table in tables:
        for root in callback_table(image, table['begin_rva'], table['end_rva']):
            rows.add({'kind': 'annotated_callback_table_slot', 'table_kind': table['kind'],
                      'source_rva': root['slot_rva'], 'target_rva': root['rva'],
                      'runtime_reachability_verified': False, 'callback_signature_verified': False})
            counts['annotated_callback_slots'] += 1
    for entry in ranges:
        detail = unwind_detail(image, entry)
        if 'chain' in detail:
            rows.add({'kind': 'chained_unwind_relationship', 'source_begin': entry.begin,
                      'source_end': entry.end, 'unwind_rva': entry.unwind, 'target': detail['chain'],
                      'semantic_function_ownership_verified': False})
            counts['chained_unwind_relationships'] += 1
        if 'handler_rva' in detail:
            rows.add({'kind': 'unwind_handler_relationship', 'source_begin': entry.begin,
                      'source_end': entry.end, 'target_rva': detail['handler_rva'],
                      'exception_behavior_verified': False})
            counts['unwind_handler_relationships'] += 1
    previous_site = -1
    ordered = True
    run = []

    def finish_run():
        if len(run) >= 2:
            rows.add({'kind': 'readonly_code_pointer_run_candidate', 'begin': run[0], 'end': run[-1] + 8,
                      'slots': len(run), 'vtable_or_initializer_identity_verified': False,
                      'object_extent_verified': False, 'rtti_verified': False})
            counts['readonly_code_pointer_run_candidates'] += 1
        run.clear()

    for kind, source in relocation_sites(image):
        if kind == 0:
            counts['absolute_padding_entries'] += 1
            continue
        reloc_types[str(kind)] += 1
        ordered = ordered and source > previous_site
        previous_site = source
        source_storage = location(image, source)
        require(source_storage['storage'] == 'file_backed', 'relocation source lacks raw bytes')
        row = {'kind': 'relocation_site', 'relocation_type': kind, 'source_rva': source,
               'source_storage': source_storage, 'pointer_or_object_semantics_verified': False}
        code_pointer = False
        if kind == 10:
            value = int.from_bytes(image.read_rva(source, 8), 'little')
            if value == 0:
                target_kind = 'null_initial_value'
            elif not image.image_base <= value < image.image_base + image.image_size:
                target_kind = 'absolute_or_external_value_unresolved'
                row['initial_absolute_value'] = value
            else:
                target = value - image.image_base
                target_storage = location(image, target)
                row['target_rva'] = target
                row['target_storage'] = target_storage
                if target_storage.get('executable') and target_storage['storage'] == 'file_backed':
                    target_kind = 'executable_address_candidate'
                    code_pointer = True
                    index = bisect_right(starts, target) - 1
                    if index >= 0 and starts[index] == target:
                        row['unwind_relation'] = 'unwind_start'
                    elif index >= 0 and target < maximum_ends[index]:
                        row['unwind_relation'] = 'inside_unwind_union'
                    else:
                        row['unwind_relation'] = 'outside_unwind_union'
                else:
                    target_kind = 'data_or_gap_address_candidate'
            row['target_kind'] = target_kind
            target_kinds[target_kind] += 1
        else:
            row['disposition'] = 'unsupported_relocation_type_semantics_pending'
        rows.add(row)
        counts['relocation_sites'] += 1
        readonly_data = not source_storage.get('executable') and not source_storage.get('writable')
        if code_pointer and readonly_data:
            if run and (source != run[-1] + 8 or len(run) == 1024):
                finish_run()
            run.append(source)
        else:
            finish_run()
    finish_run()
    rows.close()
    result = {'schema': 1, 'module': request['module'], 'input_sha256': request['input_sha256'],
              'counts': dict(counts), 'relocation_types': dict(reloc_types),
              'relocated_initial_value_kinds': dict(target_kinds), 'relocation_sites_strictly_ordered': ordered,
              'pointer_run_enumeration_order_complete': ordered,
              'rows': rows.rows, 'shards': rows.files,
              'indirect_runtime_call_graph_complete': False, 'semantic_type_recovery_complete': False,
              'nonrelocated_pointer_discovery_complete': False, 'target_executed': False}
    (output / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
    artifacts = {path.name: {'bytes': path.stat().st_size,
                            'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
                 for path in output.iterdir() if path.is_file()}
    require(sum(item['bytes'] for item in artifacts.values()) <= 256 * 1024**2, 'metadata return exceeds bound')
    return {'metadata_graph_complete': True, 'module': request['module'], 'artifacts': artifacts,
            'target_executed': False}


def main():
    request = json.loads(Path(sys.argv[1]).read_text())
    require(request['schema'] == 1, 'invalid metadata request schema')
    image_path = Path('/src/game_scarlett_master.exe')
    require(fingerprint(image_path) == request['input_sha256'], 'metadata input identity differs')
    image = open_image(image_path)
    output = Path('/work/tmp/graph')
    output.mkdir(mode=0o700)
    try:
        result = inspect(image, request, output)
        require(fingerprint(image_path) == request['input_sha256'], 'metadata input changed')
        print(json.dumps(result))
    finally:
        image.data.close()


if __name__ == '__main__':
    main()
