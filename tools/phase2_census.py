"""Static structural census. Read bounded PE bytes; never execute target code."""
from collections import Counter
import csv
import hashlib
import json
import os
import re
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).parent))
from pe_inventory import Image, InvalidImage
from llvm_decode import Decoder
from pe_startup import import_slots, executable


def require(value, message):
    if not value:
        raise ValueError(message)


def file_hash(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while block := stream.read(1024 * 1024):
            digest.update(block)
    return digest.hexdigest()


def merged_ranges(ranges):
    result = []
    for begin, end in sorted(ranges):
        require(0 <= begin < end, 'invalid interval')
        if result and begin <= result[-1][1]:
            result[-1] = (result[-1][0], max(result[-1][1], end))
        else:
            result.append((begin, end))
    return result


def interval_bytes(ranges, begin, end):
    return sum(max(0, min(last, end) - max(first, begin)) for first, last in ranges)


class Shards:
    """Bound each diagnostic output below the existing 8 MiB sandbox file limit."""
    def __init__(self, directory, prefix):
        self.directory = directory
        self.prefix = prefix
        self.stream = None
        self.bytes = 0
        self.rows = 0
        self.files = []

    def add(self, value):
        encoded = (json.dumps(value, separators=(',', ':')) + '\n').encode()
        require(len(encoded) <= 65536, 'one census row exceeds bound')
        if self.stream is None or self.bytes + len(encoded) > 4 * 1024**2:
            if self.stream:
                self.stream.close()
            name = f'{self.prefix}-{len(self.files):03}.jsonl'
            self.files.append(name)
            self.stream = (self.directory / name).open('xb')
            self.bytes = 0
        self.stream.write(encoded)
        self.bytes += len(encoded)
        self.rows += 1
        require(self.rows <= 2000000 and len(self.files) <= 128, 'census output bound exceeded')

    def close(self):
        if self.stream:
            self.stream.close()


def unwind_detail(image, entry):
    header = image.read_rva(entry.unwind, 4)
    version = header[0] & 7
    flags = header[0] >> 3
    result = {'version': version, 'flags': flags, 'prolog_bytes': header[1], 'code_slots': header[2]}
    extra = entry.unwind + 4 + ((header[2] + 1) & ~1) * 2
    image.read_rva(entry.unwind, 4 + ((header[2] + 1) & ~1) * 2)
    require(not (flags & 4 and flags & 3), 'chained unwind also names a handler')
    if flags & 4:
        begin, end, unwind = struct.unpack('<III', image.read_rva(extra, 12))
        require(begin < end, 'invalid chained runtime range')
        result['chain'] = {'begin': begin, 'end': end, 'unwind': unwind}
    elif flags & 3:
        result['handler_rva'] = int.from_bytes(image.read_rva(extra, 4), 'little')
    result['semantics_verified'] = False
    return result


def ghidra_entries(path, image_base, output):
    entries = set()
    signatures = Counter()
    count = 0
    body_sizes = Counter()
    with path.open(newline='') as stream:
        reader = csv.DictReader(stream, delimiter='\t')
        require(reader.fieldnames == ['entry', 'name', 'body_addresses', 'signature'], 'wrong Ghidra inventory schema')
        for row in reader:
            count += 1
            require(count <= 1000000, 'Ghidra function count exceeds bound')
            rva = int(row['entry'], 16) - image_base
            require(0 <= rva < 2**32 and rva not in entries, 'invalid/duplicate Ghidra entry')
            entries.add(rva)
            size = int(row['body_addresses'])
            require(size >= 1, 'empty Ghidra function body')
            body_sizes['placeholder_one_address' if size == 1 else 'multiple_addresses'] += 1
            signature = row['signature']
            signatures['contains_undefined_type' if 'undefined' in signature else 'without_undefined_spelling'] += 1
            output.add({'kind': 'ghidra_function', 'rva': rva, 'name': row['name'],
                        'body_address_count': size, 'signature': signature, 'signature_verified': False})
    return entries, {'records': count, 'body_sizes': dict(body_sizes), 'signature_spelling': dict(signatures),
                     'actual_body_coverage_exported': False, 'source_variable_total_known': False}


def reference_candidates(instruction):
    text = instruction['text']
    references = []
    if 'direct_relative_target_rva' in instruction:
        references.append({'kind': 'direct_call' if text.split(None, 1)[0].startswith('call') else 'direct_jump',
                           'source_rva': instruction['rva'], 'target_rva': instruction['direct_relative_target_rva']})
    for match in re.finditer(r'\[rip(?:\s*([+-])\s*(0x[0-9a-fA-F]+|[0-9]+))?\]', text):
        displacement = int(match.group(2), 0) if match.group(2) else 0
        if match.group(1) == '-':
            displacement = -displacement
        references.append({'kind': 'rip_relative_operand', 'source_rva': instruction['rva'],
                           'target_rva': instruction['rva'] + instruction['size'] + displacement})
    return references


def root_decode(image, roots, decoder):
    result = []
    for root in roots[:128]:
        rva = root['rva']
        item = {'kind': root['kind'], 'rva': rva, 'instructions': [], 'limit_bytes': 256,
                'semantic_function_boundary_proven': False}
        cursor = rva
        try:
            section = image.section_for(rva, 1)
            require(section.executable, 'root is outside executable bytes')
            end = min(rva + 256, section.rva + section.raw_size)
            while cursor < end and len(item['instructions']) < 64:
                data = image.read_rva(cursor, min(15, section.rva + section.raw_size - cursor))
                instruction = decoder.instruction(data, image.image_base + cursor)
                if cursor + instruction['size'] > end:
                    item['stop'] = 'bounded_sample_limit'
                    break
                row = {'rva': cursor, **instruction}
                if data[0] in (0xe8, 0xe9) and instruction['size'] == 5:
                    row['direct_relative_target_rva'] = cursor + 5 + int.from_bytes(data[1:5], 'little', signed=True)
                item['instructions'].append(row)
                cursor += instruction['size']
                if instruction['text'].split(None, 1)[0] in ('ret', 'retq', 'int3', 'jmp'):
                    item['stop'] = 'control_boundary'
                    break
            else:
                item['stop'] = 'bounded_sample_limit'
        except (ValueError, InvalidImage) as error:
            item['stop'] = 'decode_or_mapping_failure'
            item['error'] = str(error)
        result.append(item)
    return result


def census_module(image_path, table_path, metadata, directory):
    import mmap
    with image_path.open('rb') as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
        image = Image(data)
        rows = Shards(directory, 'candidates')
        entries, ghidra = ghidra_entries(table_path, image.image_base, rows)
        ranges = image.functions() if image.exception_size else []
        by_begin = {entry.begin: entry for entry in ranges}
        union = merged_ranges((entry.begin, entry.end) for entry in ranges)
        counts = Counter()
        for entry in ranges:
            detail = unwind_detail(image, entry)
            counts['ranges'] += 1
            counts['version_' + str(detail['version'])] += 1
            counts['ghidra_entry_match' if entry.begin in entries else 'missing_ghidra_entry'] += 1
            if 'chain' in detail:
                counts['chained_records'] += 1
                chain = detail['chain']
                target = by_begin.get(chain['begin'])
                counts['chain_exact_table_match' if target and (target.end, target.unwind) == (chain['end'], chain['unwind'])
                       else 'chain_not_exact_top_level_match'] += 1
            if 'handler_rva' in detail:
                counts['handler_records'] += 1
            rows.add({'kind': 'unwind_candidate', 'begin': entry.begin, 'end': entry.end,
                      'unwind': entry.unwind, 'ghidra_entry': entry.begin in entries, **detail})
        for rva in sorted(entries - by_begin.keys()):
            rows.add({'kind': 'ghidra_without_unwind_start', 'rva': rva, 'disposition': 'boundary_unproven'})
        sections = []
        for index, section in enumerate(image.sections):
            extent = section.virtual_size or section.raw_size
            covered = interval_bytes(union, section.rva, section.rva + extent) if section.executable else 0
            sections.append({'index': index, 'rva': section.rva, 'virtual_bytes': extent,
                             'raw_bytes': section.raw_size, 'zero_fill_bytes': max(0, extent - section.raw_size),
                             'flags': section.flags, 'executable': section.executable,
                             'unwind_described_bytes': covered,
                             'executable_bytes_without_unwind_extent': extent - covered if section.executable else None,
                             'disposition': 'code_candidates_not_all_decoded' if section.executable else 'data_extent_semantics_unresolved'})
        roots = list(metadata.get('roots', []))
        for table in metadata.get('constructor_tables', []):
            roots.extend({'kind': table['kind'], 'rva': item['rva']} for item in table.get('roots', []))
        root_counts = {'total': len(roots), 'unique_rvas': len({root['rva'] for root in roots}),
                       'ghidra_entry_matches': sum(root['rva'] in entries for root in roots),
                       'sampled_roots': min(128, len(roots)), 'unsampled_roots': max(0, len(roots) - 128)}
        for root in roots:
            rows.add({'kind': 'startup_root_candidate', 'root_kind': root['kind'], 'rva': root['rva'],
                      'ghidra_entry': root['rva'] in entries, 'unwind_start': root['rva'] in by_begin,
                      'boundary_proven': False})
        decoder = Decoder()
        try:
            decoded = root_decode(image, roots, decoder)
        finally:
            decoder.close()
        slots = import_slots(image)
        edge_counts = Counter()
        for sample in decoded:
            for instruction in sample['instructions']:
                for edge in reference_candidates(instruction):
                    edge_counts[edge['kind']] += 1
                    edge['root_rva'] = sample['rva']
                    edge['target_ghidra_entry'] = edge['target_rva'] in entries
                    edge['target_unwind_start'] = edge['target_rva'] in by_begin
                    edge['target_raw_executable'] = executable(image, edge['target_rva'])
                    if edge['target_rva'] in slots:
                        edge['import_slot'] = slots[edge['target_rva']]
                        edge_counts['references_to_import_slots'] += 1
                    edge['kind'] = 'sample_' + edge['kind']
                    edge['semantic_edge_proven'] = False
                    rows.add(edge)
        rows.close()
        return {'image_base': image.image_base, 'sections': sections, 'unwind': dict(counts),
                'unwind_union_bytes': sum(end - begin for begin, end in union),
                'overlapping_unwind_bytes': sum(entry.end - entry.begin for entry in ranges) - sum(end - begin for begin, end in union),
                'ghidra': ghidra, 'roots': root_counts, 'root_decode_samples': decoded,
                'sample_reference_graph': dict(edge_counts), 'full_call_graph_complete': False,
                'candidate_files': rows.files, 'candidate_rows': rows.rows,
                'types': {'prototype_spellings_counted': True, 'structure_layouts_exported': False,
                          'vtable_candidates_verified': 0, 'ownership_or_aliases_proven': False},
                'remaining': ['instruction/body coverage', 'non-unwind function candidates', 'indirect calls and jump tables',
                              'cold/chained ownership', 'semantic signatures and structures', 'global/data semantics',
                              'symbol/library matches', 'complete call/data/type evidence graph'],
                'semantic_recovery_complete': False}


def main():
    manifest_path = Path(sys.argv[1])
    output = Path(sys.argv[2])
    manifest = json.loads(manifest_path.read_text())
    require(manifest.get('schema') == 1 and 1 <= len(manifest['modules']) <= 64, 'invalid census manifest')
    require(os.statvfs(Path(__file__)).f_flag & os.ST_RDONLY, 'census source is writable')
    require(os.statvfs(manifest_path).f_flag & os.ST_RDONLY, 'census metadata is writable')
    output.mkdir(exist_ok=False)
    summaries = []
    for module in manifest['modules']:
        name = module['name']
        require(name.isascii() and name.replace('_', '').replace('-', '').replace('.', '').isalnum(), 'unsafe module name')
        image_path = manifest_path.parent / name
        table_path = manifest_path.parent / (name + '.functions.tsv')
        for path, identity in ((image_path, module['input']), (table_path, module['functions'])):
            require(path.is_file() and path.stat().st_nlink == 1 and path.stat().st_size == identity['bytes'], 'census input size differs')
            require(os.statvfs(path).f_flag & os.ST_RDONLY, 'census input writable')
            require(file_hash(path) == identity['sha256'], 'census input hash differs')
        directory = output / name
        directory.mkdir()
        summary = census_module(image_path, table_path, module['metadata'], directory)
        summary['module'] = name
        summary['input_sha256'] = module['input']['sha256']
        summary['ghidra_snapshot_sha256'] = module['functions']['sha256']
        require(file_hash(image_path) == module['input']['sha256'] and file_hash(table_path) == module['functions']['sha256'], 'census input changed')
        (directory / 'summary.json').write_text(json.dumps(summary, indent=2) + '\n')
        summaries.append({key: summary[key] for key in ('module', 'input_sha256', 'ghidra', 'unwind', 'roots')})
    artifacts = {path.relative_to(output).as_posix(): {'bytes': path.stat().st_size, 'sha256': file_hash(path)}
                 for path in sorted(output.rglob('*')) if path.is_file()}
    (output / 'manifest.json').write_text(json.dumps({'modules': summaries, 'artifacts': artifacts,
                'metadata_sha256': file_hash(manifest_path), 'target_executed': False}, indent=2) + '\n')
    print(json.dumps({'census_complete': True, 'modules': len(summaries), 'artifacts': len(artifacts), 'semantic_recovery_complete': False}))


if __name__ == '__main__':
    main()
