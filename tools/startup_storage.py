"""Bounded static startup storage/dispatch observations; never execute input code."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, '/packages')
from capstone import CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_MEM, X86_OP_REG, X86_REG_RIP
from pe_inventory import InvalidImage, fingerprint, open_image
from pe_startup import directory, executable, import_slots, integer
from x64_flow import FlowDecoder
from startup_graph import StartupGraph


def require(value, message):
    if not value:
        raise ValueError(message)


def virtual_bytes(image, rva, size):
    require(type(rva) is int and type(size) is int and rva >= 0 and 1 <= size <= 256, 'invalid bounded virtual read')
    matches = [section for section in image.sections if section.rva <= rva
               and rva + size <= section.rva + max(section.virtual_size, section.raw_size)]
    require(len(matches) == 1, 'virtual read lacks unique section')
    section = matches[0]
    raw = max(0, min(size, section.rva + section.raw_size - rva))
    data = (image.read_rva(rva, raw) if raw else b'') + b'\0' * (size - raw)
    return {'hex': data.hex(), 'file_backed_bytes': raw, 'zero_fill_bytes': size - raw,
            'section_rva': section.rva, 'section_flags': section.flags,
            'writable_section': bool(section.flags & 0x80000000), 'executable_section': section.executable}


def decode_rows(image, targets, decoder):
    results = []
    total = 0
    for target in targets:
        instructions = []
        require(0 < target['end_rva'] - target['rva'] <= 4096, 'storage target extent exceeds bound')
        data = image.read_rva(target['rva'], target['end_rva'] - target['rva'])
        require(hashlib.sha256(data).hexdigest() == target['code_sha256'], 'storage target byte hash differs')
        for row in target['instructions']:
            rva = row['rva']
            raw = image.read_rva(rva, min(15, target['end_rva'] - rva))
            decoded = decoder.decode(raw, image.image_base + rva)
            instruction = next(decoder.capstone.disasm(raw, image.image_base + rva, count=1))
            require(decoded['size'] == row['size'] == instruction.size, 'storage independent boundary differs')
            observed = {'rva': rva, 'size': instruction.size, 'text': decoded['text'], 'mnemonic': instruction.mnemonic,
                        'independent_boundaries_match': True, 'locked_prefix': 0xf0 in instruction.prefix,
                        'register_operands': [instruction.reg_name(op.reg) for op in instruction.operands if op.type == X86_OP_REG],
                        'memory': []}
            for op in instruction.operands:
                if op.type != X86_OP_MEM:
                    continue
                memory = op.mem
                address_forming = instruction.mnemonic == 'lea'
                access = {'base': instruction.reg_name(memory.base), 'index': instruction.reg_name(memory.index),
                          'scale': memory.scale, 'displacement': memory.disp,
                          'segment': instruction.reg_name(memory.segment), 'width': op.size,
                          'read': bool(op.access & CS_AC_READ) and not address_forming,
                          'write': bool(op.access & CS_AC_WRITE) and not address_forming,
                          'address_forming_only': address_forming}
                if memory.base == X86_REG_RIP and not memory.index:
                    access['address_rva'] = rva + instruction.size + memory.disp
                observed['memory'].append(access)
            instructions.append(observed)
            total += 1
            require(total <= 16384, 'storage instruction budget exceeded')
        results.append({'rva': target['rva'], 'instructions': instructions})
    return results


def dispatch_contract(image, slot, decoder):
    rva, size = directory(image, 10)
    require(rva and size >= 128, 'load config does not include guard dispatch')
    declared = integer(image, rva, 4)
    require(128 <= declared <= size, 'invalid load-config declared extent')
    named_cell = integer(image, rva + 120, 8) - image.image_base
    require(named_cell == slot, 'requested slot is not declared guard dispatch cell')
    value = virtual_bytes(image, slot, 8)
    initial = int.from_bytes(bytes.fromhex(value['hex']), 'little') - image.image_base
    require(executable(image, initial), 'initial dispatch target is not executable')
    decoded = decoder.decode(image.read_rva(initial, 15), image.image_base + initial)
    return {'slot_rva': slot, 'load_config_rva': rva, 'load_config_field_offset': 120,
            'field': 'GuardCFDispatchFunctionPointer', 'initial_pointer': value,
            'initial_stub_rva': initial, 'initial_stub_instruction': decoded,
            'stub_jumps_through_rax': decoded['kind'] == 'jump' and decoded['text'].replace('\t', ' ') == 'jmp rax',
            'ultimate_callback_static_resolution_claimed': False, 'loader_override_not_excluded': True}


def callback_table(image, begin, end):
    require(0 <= begin < end and (end - begin) % 8 == 0 and end - begin <= 4096, 'invalid callback-table extent')
    section = image.section_for(begin, end - begin)
    require(not section.executable and not section.flags & 0x80000000, 'callback table is not read-only data')
    values = []
    for slot in range(begin, end, 8):
        target = integer(image, slot, 8)
        if target:
            require(target >= image.image_base and executable(image, target - image.image_base), 'callback pointer is not executable')
        values.append({'slot_rva': slot, 'value': target, 'target_rva': target - image.image_base if target else None})
    return {'begin_rva': begin, 'end_rva': end, 'slot_bytes': 8, 'entries': values,
            'nonzero_slots': sum(bool(item['value']) for item in values),
            'unique_nonzero_targets': len({item['target_rva'] for item in values if item['value']}),
            'read_only_image_section': True, 'runtime_execution_order_verified': False}


def main():
    request = json.loads(Path(sys.argv[1]).read_text())
    path = Path('/src/game_scarlett_master.exe')
    require(fingerprint(path) == request['input_sha256'], 'storage input identity differs')
    require(1 <= len(request['targets']) <= 64 and len(request['cells']) <= 64, 'storage request exceeds bound')
    image = open_image(path)
    decoder = FlowDecoder()
    try:
        functions = decode_rows(image, request['targets'], decoder)
        cells = []
        for cell in request['cells']:
            accesses = []
            for function in functions:
                for row in function['instructions']:
                    for access in row['memory']:
                        if access.get('address_rva') == cell:
                            accesses.append({'function_rva': function['rva'], 'instruction_rva': row['rva'],
                                             'mnemonic': row['mnemonic'], 'locked_prefix': row['locked_prefix'], **access})
            widths = sorted({item['width'] for item in accesses if item['read'] or item['write']})
            count = max(widths, default=1)
            cells.append({'rva': cell, 'initial_storage': virtual_bytes(image, cell, count), 'accesses': accesses,
                          'observed_access_widths': widths, 'all_writers_enumerated': False,
                          'source_type_semantics_verified': False})
        result = {'schema': 1, 'input_sha256': request['input_sha256'], 'functions': functions, 'cells': cells,
                  'target_executed': False, 'complete_type_inventory': False}
        if 'dispatch_slot' in request:
            result['dispatch'] = dispatch_contract(image, request['dispatch_slot'], decoder)
        if 'callback_table' in request:
            result['callback_table'] = callback_table(image, *request['callback_table'])
        if 'tail_target' in request:
            graph = StartupGraph(image, decoder, max_nodes=4, max_instructions=128, per_node=64)
            result['tail_target'] = graph.node(request['tail_target'])
        tls, tls_size = directory(image, 9)
        if tls:
            require(tls_size >= 40, 'truncated TLS descriptor')
            result['tls_index'] = {'rva': integer(image, tls + 16, 8) - image.image_base,
                                   'descriptor_field_offset': 16, 'element_width': 4,
                                   'declared_callback_array_rva': integer(image, tls + 24, 8) - image.image_base}
        require(fingerprint(path) == request['input_sha256'], 'storage input changed')
        encoded = json.dumps(result)
        require(len(encoded.encode()) <= 7 * 1024**2, 'storage result exceeds bound')
        print(encoded)
    finally:
        decoder.close()
        image.data.close()


if __name__ == '__main__':
    main()
