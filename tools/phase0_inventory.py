"""Read-only input/dependency inventory. All emitted target records are private."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time
import zipfile

sys.path.insert(0, str(Path(__file__).parent))
from pe_inventory import Image, InvalidImage
from pe_startup import callback_table, directory, import_slots, integer, startup_roots, string


def imports(image, delayed=False):
    if not delayed:
        return list(import_slots(image).values())
    rva, size = directory(image, 13)
    if not rva:
        return []
    if not 32 <= size <= 1024 * 1024:
        raise InvalidImage('delay-import directory exceeds bounds')
    result = []
    for offset in range(0, size - 31, 32):
        fields = struct.unpack('<8I', image.read_rva(rva + offset, 32))
        if not any(fields):
            return result
        attributes, name, _, first, lookup, _, _, _ = fields
        if attributes & ~1:
            raise InvalidImage('unsupported delay-import attributes')
        if not attributes & 1:
            name -= image.image_base
            first -= image.image_base
            lookup -= image.image_base
        if not name or not first or not lookup:
            raise InvalidImage('incomplete delay-import descriptor')
        library = string(image, name)
        for index in range(16385):
            thunk = integer(image, lookup + index * 8, 8)
            if not thunk:
                break
            if index == 16384 or len(result) >= 65536:
                raise InvalidImage('delay-import slot limit exceeded')
            image.read_rva(first + index * 8, 8)
            if thunk & (1 << 63):
                if thunk & ~((1 << 63) | 0xffff):
                    raise InvalidImage('invalid delay ordinal')
                symbol = {'ordinal': thunk & 0xffff}
            else:
                if not attributes & 1:
                    thunk -= image.image_base
                image.read_rva(thunk, 2)
                symbol = {'name': string(image, thunk + 2)}
            result.append({'library': library, **symbol})
        else:
            raise InvalidImage('unterminated delay-import slots')
    raise InvalidImage('unterminated delay-import descriptors')


def exports(image):
    rva, size = directory(image, 0)
    if not rva:
        return []
    if size < 40:
        raise InvalidImage('truncated export directory')
    fields = struct.unpack('<IIHH7I', image.read_rva(rva, 40))
    base, count, named_count, functions, names, ordinals = fields[5:]
    if count > 65536 or named_count > count:
        raise InvalidImage('export count exceeds bounds')
    named = {}
    for index in range(named_count):
        name_rva = integer(image, names + index * 4, 4)
        slot = integer(image, ordinals + index * 2, 2)
        if slot >= count:
            raise InvalidImage('export name ordinal outside table')
        named.setdefault(slot, []).append(string(image, name_rva))
    result = []
    for index in range(count):
        target = integer(image, functions + index * 4, 4)
        if not target:
            continue
        item = {'ordinal': base + index, 'names': named.get(index, []), 'rva': target}
        if rva <= target < rva + size:
            item['forwarder'] = string(image, target)
        else:
            matches = [section for section in image.sections
                       if section.rva <= target < section.rva + max(section.virtual_size, section.raw_size)]
            if len(matches) != 1:
                raise InvalidImage('export outside mapped image sections')
            section = matches[0]
            if target >= section.rva + section.raw_size:
                if section.executable:
                    raise InvalidImage('executable export has no file bytes')
                item['storage'] = 'virtual_zero_fill'
        result.append(item)
    return result


def relocations(image):
    rva, size = directory(image, 5)
    if not rva:
        return {'entries': 0, 'types': {}}
    if size > 32 * 1024 * 1024:
        raise InvalidImage('relocation table exceeds bounds')
    offset = 0
    types = Counter()
    while offset < size:
        page, block_size = struct.unpack('<II', image.read_rva(rva + offset, 8))
        if block_size < 8 or block_size % 2 or offset + block_size > size:
            raise InvalidImage('invalid relocation block')
        data = image.read_rva(rva + offset + 8, block_size - 8)
        for (entry,) in struct.iter_unpack('<H', data):
            kind = entry >> 12
            if kind:
                image.section_for(page + (entry & 0xfff), 1)
                types[str(kind)] += 1
        offset += block_size
    return {'entries': sum(types.values()), 'types': dict(types)}


def debug_records(image):
    rva, size = directory(image, 6)
    if not rva:
        return []
    if size % 28 or size > 28 * 256:
        raise InvalidImage('invalid debug directory size')
    records = []
    for offset in range(0, size, 28):
        fields = struct.unpack('<IIHHIIII', image.read_rva(rva + offset, 28))
        kind, length, _, file_offset = fields[4:]
        if length > 1024 * 1024:
            raise InvalidImage('debug record exceeds bound')
        data = image.bytes(file_offset, length) if length else b''
        record = {'type': kind, 'bytes': length}
        if kind == 2 and data.startswith(b'RSDS') and len(data) >= 25:
            path, separator, _ = data[24:].partition(b'\0')
            if not separator:
                raise InvalidImage('unterminated CodeView path')
            record['pdb_path'] = path.decode('utf-8', 'replace')
            record['pdb_guid_bytes'] = data[4:20].hex()
            record['pdb_age'] = int.from_bytes(data[20:24], 'little')
        records.append(record)
    return records


def directoryless_data_pe(data):
    """Catalog containers can use PE headers without any executable code or directories."""
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    if data[pe:pe + 4] != b'PE\0\0':
        raise InvalidImage('invalid data PE signature')
    machine, count, _, _, _, optional_size, _ = struct.unpack_from('<HHIIIHH', data, pe + 4)
    optional = pe + 24
    if machine != 0x8664 or not 1 <= count <= 96 or optional_size < 112:
        raise InvalidImage('unsupported directoryless PE header')
    if optional + optional_size + count * 40 > len(data):
        raise InvalidImage('truncated data PE headers')
    if struct.unpack_from('<H', data, optional)[0] != 0x20b:
        raise InvalidImage('directoryless PE requires PE32+')
    if struct.unpack_from('<I', data, optional + 108)[0]:
        raise InvalidImage('data PE has directories')
    if struct.unpack_from('<I', data, optional + 16)[0]:
        raise InvalidImage('directoryless PE has an executable entry')
    sections = []
    image_size = struct.unpack_from('<I', data, optional + 56)[0]
    for index in range(count):
        position = optional + optional_size + index * 40
        virtual_size, rva, raw_size, raw_offset = struct.unpack_from('<IIII', data, position + 8)
        flags = struct.unpack_from('<I', data, position + 36)[0]
        if flags & 0x20000000:
            raise InvalidImage('directoryless PE contains executable sections')
        if raw_offset + raw_size > len(data) or rva + max(virtual_size, raw_size) > image_size:
            raise InvalidImage('data PE section exceeds bounds')
        sections.append({'name': bytes(data[position:position + 8]).rstrip(b'\0').decode('ascii', 'replace'),
                         'rva': rva, 'virtual_bytes': virtual_size, 'raw_bytes': raw_size, 'flags': flags})
    return {'format': 'PE32+', 'architecture': 'AMD64', 'code_kind': 'data_only',
            'sections': sections, 'image_bytes': image_size, 'directories': [],
            'roots': [], 'imports': [], 'delay_imports': [], 'exports': [],
            'relocations': {'entries': 0, 'types': {}}, 'debug': [], 'unwind_ranges': 0,
            'constructor_tables': [], 'constructor_discovery': 'no declared entry/code/directories',
            'dll_string_candidates': [], 'dynamic_dependency_coverage': 'data container; no declared CPU code'}


def pe_metadata(data, annotations=()):
    if len(data) >= 64:
        pe = struct.unpack_from('<I', data, 0x3c)[0]
        if pe + 24 + 112 <= len(data) and struct.unpack_from('<I', data, pe + 24 + 108)[0] == 0:
            return directoryless_data_pe(data)
    image = Image(data)
    pe = struct.unpack_from('<I', data, 0x3c)[0]
    section_table = pe + 24 + struct.unpack_from('<H', data, pe + 20)[0]
    sections = []
    library_literals = set()
    for index, section in enumerate(image.sections):
        name = bytes(data[section_table + index * 40:section_table + index * 40 + 8]).rstrip(b'\0').decode('ascii', 'replace')
        sections.append({'name': name, 'rva': section.rva, 'virtual_bytes': section.virtual_size,
                         'raw_bytes': section.raw_size, 'flags': section.flags})
        if not section.executable and section.raw_size <= 64 * 1024 * 1024:
            raw = image.bytes(section.raw_offset, section.raw_size)
            for match in re.finditer(rb'[A-Za-z0-9_+.\-]{1,120}\.dll\x00', raw, re.IGNORECASE):
                library_literals.add(match.group()[:-1].decode('ascii'))
    constructors = []
    for annotation in annotations:
        roots = callback_table(image, annotation['begin_rva'], annotation['end_rva'])
        constructors.append({'kind': annotation['kind'], 'begin_rva': annotation['begin_rva'],
                             'end_rva': annotation['end_rva'], 'roots': roots,
                             'basis': 'prior reviewed explicit pointer-table extent'})
    runtime_ranges = image.functions() if image.exception_rva else []
    managed = bool(directory(image, 14)[0])
    return {'format': 'PE32+', 'architecture': 'AMD64',
            'code_kind': 'managed_or_mixed' if managed else 'native',
            'image_base': image.image_base, 'image_bytes': image.image_size,
            'sections': sections, 'directories': image.directories,
            'roots': startup_roots(image), 'imports': imports(image),
            'delay_imports': imports(image, delayed=True), 'exports': exports(image),
            'relocations': relocations(image), 'debug': debug_records(image),
            'unwind_ranges': len(runtime_ranges),
            'constructor_tables': constructors,
            'constructor_discovery': 'explicit reviewed tables only; remaining location/reachability unresolved',
            'dll_string_candidates': sorted(library_literals),
            'dynamic_dependency_coverage': 'literal candidates only; computed names and runtime use unresolved'}


def identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def inventory_file(path, relative, annotations, progress):
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise ValueError('nonregular input is not admitted')
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, 'rb') as stream:
        if identity(os.fstat(stream.fileno())) != identity(before):
            raise ValueError('input identity changed before read')
        prefix = stream.read(4096)
        hasher = hashlib.sha256()
        hasher.update(prefix)
        observed = len(prefix)
        while chunk := stream.read(8 * 1024 * 1024):
            hasher.update(chunk)
            observed += len(chunk)
            progress(relative, observed, before.st_size)
        sha256 = hasher.hexdigest()
        if observed != before.st_size or identity(os.fstat(stream.fileno())) != identity(before):
            raise ValueError('input changed while hashing')
        record = {'path': relative, 'bytes': observed, 'sha256': sha256,
                  'device': before.st_dev, 'inode': before.st_ino,
                  'mtime_ns': before.st_mtime_ns, 'ctime_ns': before.st_ctime_ns,
                  'hash_basis': 'fresh_stream'}
        if prefix.startswith(b'MZ'):
            if observed > 256 * 1024 * 1024:
                raise ValueError('PE exceeds reviewed parser bound')
            stream.seek(0)
            raw = stream.read()
            if hashlib.sha256(raw).hexdigest() != sha256:
                raise ValueError('PE changed before parse')
            record['disposition'] = 'cpu_module'
            record['pe'] = pe_metadata(raw, annotations.get(sha256, []))
            if record['pe']['code_kind'] == 'data_only':
                record['disposition'] = 'pe_data_container'
        elif zipfile.is_zipfile(stream):
            stream.seek(0)
            with zipfile.ZipFile(stream) as archive:
                members = archive.infolist()
                if len(members) > 100000:
                    raise ValueError('ZIP member bound exceeded')
                record['members'] = [{'name': item.filename, 'bytes': item.file_size,
                                      'compressed_bytes': item.compress_size, 'crc32': item.CRC,
                                      'encrypted': bool(item.flag_bits & 1),
                                      'disposition': 'directory' if item.is_dir() else 'not_extracted_or_executed'}
                                     for item in members]
            record['disposition'] = 'archive_metadata_only'
        else:
            extension = path.suffix.lower()
            record['disposition'] = (
                'opaque_asset_container' if extension in ('.rpf', '.xvd') else
                'symbol_file' if extension in ('.pdb', '.dbg') else
                'script_or_bytecode' if extension in ('.ysc', '.xsc', '.csc', '.lua', '.js', '.py', '.dll.net', '.class', '.dex') else
                'configuration_or_metadata' if extension in ('.xml', '.config', '.json', '.bin', '.pri') else
                'data_or_metadata')
            record['format_prefix_hex'] = prefix[:16].hex()
        if identity(os.fstat(stream.fileno())) != identity(before):
            raise ValueError('input changed while inspecting')
    if identity(path.lstat()) != identity(before):
        raise ValueError('input path identity changed')
    return record


def scan(root, annotations):
    root = Path(root)
    paths = []
    for directory_path, directories, filenames in os.walk(root, followlinks=False):
        for name in directories + filenames:
            if (Path(directory_path) / name).is_symlink():
                raise ValueError('symlink in intended input tree')
        for name in filenames:
            paths.append(Path(directory_path) / name)
            if len(paths) > 100000:
                raise ValueError('file-count bound exceeded')
    paths.sort(key=lambda path: path.relative_to(root).as_posix())
    total_bytes = sum(path.stat().st_size for path in paths)
    last_progress = time.monotonic()

    def progress(relative, done, size):
        nonlocal last_progress
        if time.monotonic() - last_progress >= 10:
            print(json.dumps({'event': 'progress', 'path': relative, 'hashed_bytes': done,
                              'file_bytes': size}), flush=True)
            last_progress = time.monotonic()

    count = 0
    observed_bytes = 0
    identities = {}
    print(json.dumps({'event': 'begin', 'files': len(paths), 'bytes': total_bytes,
                      'game_code_executed': False}), flush=True)
    for path in paths:
        relative = path.relative_to(root).as_posix()
        record = inventory_file(path, relative, annotations, progress)
        print(json.dumps({'event': 'file', 'record': record}, sort_keys=True), flush=True)
        count += 1
        observed_bytes += record['bytes']
        identities[record['path']] = (record['device'], record['inode'], record['bytes'],
                                      record['mtime_ns'], record['ctime_ns'])
    final_paths = sorted(path.relative_to(root).as_posix() for path in root.rglob('*') if path.is_file())
    if final_paths != [path.relative_to(root).as_posix() for path in paths]:
        raise ValueError('input tree membership changed')
    for relative, expected in identities.items():
        if identity((root / relative).lstat()) != expected:
            raise ValueError('previously inventoried input changed before completion')
    print(json.dumps({'event': 'complete', 'files': count, 'bytes': observed_bytes,
                      'fresh_stream_bytes': observed_bytes,
                      'game_code_executed': False, 'all_observed_files_hashed': True}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('scan',))
    parser.add_argument('root', type=Path)
    parser.add_argument('--annotations', type=Path)
    arguments = parser.parse_args()
    annotations = {}
    if arguments.annotations:
        if arguments.annotations.stat().st_size > 1024 * 1024:
            raise ValueError('annotation manifest exceeds bound')
        annotations = json.loads(arguments.annotations.read_text())
    scan(arguments.root, annotations)


if __name__ == '__main__':
    main()
