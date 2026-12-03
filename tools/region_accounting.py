"""Exact structural region dispositions; unknown semantics remain explicit."""
from collections import Counter
import hashlib
import heapq
from itertools import groupby
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent))
from pe_inventory import open_image, fingerprint
from phase2_census import Shards


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def union_ranges(ranges):
    result = []
    for begin, end in sorted(ranges):
        require(type(begin) is int and type(end) is int and 0 <= begin < end, 'invalid accounting interval')
        if result and begin <= result[-1][1]:
            result[-1] = (result[-1][0], max(result[-1][1], end))
        else:
            result.append((begin, end))
    return result


def events(label, ranges):
    for begin, end in ranges:
        yield begin, label, 1
        yield end, label, -1


def partition(begin, end, claims):
    """Yield a complete disjoint partition with all overlapping evidence labels."""
    require(type(begin) is int and type(end) is int and 0 <= begin < end, 'invalid region extent')
    streams = []
    for label, ranges in claims.items():
        normalized = union_ranges(ranges)
        require(all(begin <= first < last <= end for first, last in normalized), 'claim escapes region')
        streams.append(events(label, normalized))
    active = set()
    cursor = begin
    for position, rows in groupby(heapq.merge(*streams), key=lambda row: row[0]):
        if cursor < position:
            yield cursor, position, tuple(sorted(active))
        for unused_position, label, delta in rows:
            if delta == 1:
                require(label not in active, 'duplicate active claim')
                active.add(label)
            else:
                require(label in active, 'unmatched claim end')
                active.remove(label)
        cursor = position
    if cursor < end:
        yield cursor, end, tuple(sorted(active))
    require(not active, 'unterminated accounting claim')


def clipped(ranges, begin, end):
    return [(max(first, begin), min(last, end)) for first, last in ranges if first < end and begin < last]


def code_disposition(labels):
    if 'normal_flow_verified' in labels:
        return 'normal_flow_verified_semantics_pending'
    if 'unwind_candidate' in labels:
        return 'unwind_candidate_boundary_unverified'
    return 'code_region_unclassified'


def verified_ranges(image, functions):
    require(isinstance(functions, list) and len(functions) <= 4096, 'verified function request exceeds bound')
    result = []
    entries = set()
    for function in functions:
        entry = function['rva']
        require(type(entry) is int and entry not in entries, 'duplicate verified entry')
        entries.add(entry)
        require(function['normal_flow_closed'] is True, 'function closure evidence missing')
        digest = function['report_sha256']
        require(isinstance(digest, str) and len(digest) == 64 and all(char in '0123456789abcdef' for char in digest),
                'verified function provenance missing')
        body = function['ranges']
        require(1 <= len(body) <= 4096, 'verified body range count exceeds bound')
        require(any(row['begin'] <= entry < row['end'] for row in body), 'verified body omits entry')
        for row in body:
            begin, end = row['begin'], row['end']
            require(type(begin) is int and type(end) is int and 0 <= begin < end, 'invalid verified body range')
            require(image.section_for(begin, end - begin).executable, 'verified body is not executable')
            result.append((begin, end))
    require(sum(last - first for first, last in result) ==
            sum(last - first for first, last in union_ranges(result)), 'verified body ownership overlap')
    return union_ranges(result)


def account(image, request, output):
    rows = Shards(output, 'regions')
    totals = Counter()
    raw_tail_bytes = 0
    section_summaries = []
    verified = verified_ranges(image, request['verified_functions'])
    unwind = image.functions() if image.exception_size else []
    candidates = union_ranges((item.begin, item.end) for item in unwind)
    virtual_sections = []
    physical_sections = []
    metadata = []
    for index, (rva, size) in enumerate(image.directories):
        if not rva and not size:
            continue
        require(rva and size, 'partial data directory')
        if index == 4:
            require(rva + size <= len(image.data), 'certificate file range exceeds input')
            metadata.append({'directory': index, 'begin': rva, 'end': rva + size,
                             'coordinate': 'file_offset', 'semantic_validation': 'pending'})
        else:
            require(rva + size <= image.image_size, 'directory exceeds virtual image')
            metadata.append({'directory': index, 'begin': rva, 'end': rva + size,
                             'coordinate': 'rva', 'semantic_validation': 'pending'})
    for index, section in enumerate(image.sections):
        begin = section.rva
        end = begin + max(section.virtual_size, section.raw_size)
        if begin == end:
            section_summaries.append({'index': index, 'bytes': 0, 'disposition': 'empty_section'})
            continue
        virtual_extent = section.virtual_size or section.raw_size
        claims = {'file_backed': [(begin, begin + section.raw_size)] if section.raw_size else [],
                  'nominal_virtual_extent': [(begin, begin + virtual_extent)]}
        if section.executable:
            claims['unwind_candidate'] = clipped(candidates, begin, end)
            claims['normal_flow_verified'] = clipped(verified, begin, end)
        for directory in metadata:
            if directory['coordinate'] == 'rva':
                claims['directory_' + str(directory['directory'])] = clipped(
                    [(directory['begin'], directory['end'])], begin, end)
        counted = 0
        categories = Counter()
        for first, last, labels in partition(begin, end, claims):
            if section.executable:
                disposition = code_disposition(labels)
            elif 'file_backed' in labels:
                disposition = 'initialized_data_semantics_pending'
            else:
                disposition = 'zero_fill_data_semantics_pending'
            span = last - first
            backing = 'file_backed' if 'file_backed' in labels else 'zero_fill'
            nominal = 'nominal_virtual_extent' in labels
            rows.add({'coordinate': 'rva', 'section': index, 'begin': first, 'end': last,
                      'disposition': disposition, 'backing': backing, 'nominal_virtual_extent': nominal,
                      'support': labels, 'exception_or_source_semantics_verified': False})
            categories[disposition] += span
            totals[disposition] += span
            raw_tail_bytes += span if not nominal else 0
            counted += span
        require(counted == end - begin, 'section accounting gap or double count')
        virtual_sections.append((begin, end))
        if section.raw_size:
            physical_sections.append((section.raw_offset, section.raw_offset + section.raw_size))
        section_summaries.append({'index': index, 'begin': begin, 'end': end, 'bytes': counted,
                                  'executable': section.executable, 'flags': section.flags,
                                  'disposition_bytes': dict(categories)})
    pe = image.unpack('I', 0x3c)[0]
    headers = image.unpack('I', pe + 24 + 60)[0]
    require(0 < headers <= len(image.data) and headers <= image.image_size, 'invalid header extent')
    image_counts = Counter()
    for first, last, labels in partition(0, image.image_size,
                                       {'sections': virtual_sections, 'headers': [(0, headers)]}):
        require(not ('sections' in labels and 'headers' in labels), 'section aliases mapped headers')
        disposition = 'section_extent' if 'sections' in labels else (
            'pe_headers_format_only' if 'headers' in labels else 'image_gap_mapping_semantics_pending')
        image_counts[disposition] += last - first
        rows.add({'coordinate': 'rva_image', 'begin': first, 'end': last, 'disposition': disposition})
    file_claims = {'raw_sections': physical_sections, 'headers': [(0, headers)]}
    certificates = [(row['begin'], row['end']) for row in metadata if row['coordinate'] == 'file_offset']
    file_claims['certificates'] = certificates
    file_counts = Counter()
    for first, last, labels in partition(0, len(image.data), file_claims):
        disposition = 'raw_section_bytes' if 'raw_sections' in labels else (
            'pe_file_headers' if 'headers' in labels else (
                'certificate_bytes_unverified' if 'certificates' in labels else 'file_gap_or_overlay_unclassified'))
        file_counts[disposition] += last - first
        rows.add({'coordinate': 'file_offset', 'begin': first, 'end': last,
                  'disposition': disposition, 'support': labels})
    rows.close()
    require(sum(image_counts.values()) == image.image_size, 'image accounting incomplete')
    require(sum(file_counts.values()) == len(image.data), 'file accounting incomplete')
    require(sum(totals.values()) == sum(end - begin for begin, end in virtual_sections), 'section dispositions overlap')
    for directory in metadata:
        if directory['coordinate'] == 'rva':
            covered = sum(end - begin for begin, end in clipped(
                virtual_sections, directory['begin'], directory['end']))
            directory['section_covered_bytes'] = covered
            directory['outside_section_extent_bytes'] = directory['end'] - directory['begin'] - covered
    result = {'schema': 1, 'module': request['module'], 'input_sha256': request['input_sha256'],
              'verified_function_entries': len(request['verified_functions']),
              'unwind_candidate_records': len(unwind), 'body_ownership_globally_complete': False,
              'sections': section_summaries, 'section_disposition_bytes': dict(totals),
              'raw_tail_mapping_semantics_pending_bytes': raw_tail_bytes,
              'raw_section_alias_bytes': sum(end - begin for begin, end in physical_sections) -
                  sum(end - begin for begin, end in union_ranges(physical_sections)),
              'virtual_image_disposition_bytes': dict(image_counts), 'file_disposition_bytes': dict(file_counts),
              'data_directories': metadata, 'rows': rows.rows, 'shards': rows.files,
              'target_executed': False, 'semantic_recovery_complete': False}
    (output / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
    artifacts = {path.name: {'bytes': path.stat().st_size,
                            'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
                 for path in output.iterdir() if path.is_file()}
    require(sum(item['bytes'] for item in artifacts.values()) <= 256 * 1024**2, 'region return aggregate exceeds bound')
    return {'region_accounting_complete': True, 'module': request['module'], 'artifacts': artifacts,
            'target_executed': False}


def main():
    request = json.loads(Path(sys.argv[1]).read_text())
    require(request['schema'] == 1, 'invalid region request schema')
    image_path = Path('/src/game_scarlett_master.exe')
    require(fingerprint(image_path) == request['input_sha256'], 'region input identity differs')
    image = open_image(image_path)
    output = Path('/work/tmp/regions')
    output.mkdir(mode=0o700)
    try:
        result = account(image, request, output)
        require(fingerprint(image_path) == request['input_sha256'], 'region input changed')
        print(json.dumps(result))
    finally:
        image.data.close()


if __name__ == '__main__':
    main()
