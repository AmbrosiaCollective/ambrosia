"""Bounded static-analysis plans; all target-derived outputs must remain private."""
import hashlib
import re


MAX_TARGETS = 32
MAX_TARGET_SIZE = 4096
MAX_BYTES = 65536
MAX_INSTRUCTIONS = 8192
MAX_PLAN_BYTES = 262144
KINDS = {'normal', 'call', 'jump', 'conditional', 'return', 'trap'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def parse(plan, snapshot):
    require(type(plan) is str and len(plan.encode('ascii')) <= MAX_PLAN_BYTES,
            'plan exceeds bounded ASCII domain')
    require(type(snapshot) is bytes and 1 <= len(snapshot) <= MAX_BYTES,
            'snapshot exceeds target byte budget')
    lines = plan.splitlines()
    require(lines and lines[0] == 'ambrosia-batch-v1\t' + hashlib.sha256(snapshot).hexdigest(),
            'snapshot identity mismatch')
    targets = []
    count = 0
    offset = 0
    occupied = []
    for line in lines[1:]:
        fields = line.split('\t')
        if fields[0] == 'F':
            require(len(fields) == 5 and len(targets) < MAX_TARGETS, 'invalid target record')
            require(re.fullmatch(r'[0-9a-f]{1,16}', fields[1]) is not None,
                    'invalid target address')
            require(all(re.fullmatch(r'[0-9]{1,5}', value) for value in fields[2:4]),
                    'invalid target size/offset')
            address, start, size = int(fields[1], 16), int(fields[2]), int(fields[3])
            require(0x10000 <= address < 2**63 and 1 <= size <= MAX_TARGET_SIZE
                    and address + size < 2**63 and start == offset
                    and start + size <= len(snapshot), 'invalid target extent')
            require(all(address + size <= other or address >= end for other, end in occupied),
                    'overlapping targets')
            require(fields[4] == hashlib.sha256(snapshot[start:start + size]).hexdigest(),
                    'target identity mismatch')
            targets.append({'address': address, 'offset': start, 'size': size,
                            'sha256': fields[4], 'instructions': []})
            occupied.append((address, address + size))
            offset += size
        elif fields[0] == 'I':
            require(len(fields) == 4 and targets, 'instruction without target')
            require(re.fullmatch(r'[0-9a-f]{1,16}', fields[1]) is not None
                    and re.fullmatch(r'[0-9]{1,2}', fields[2]) is not None,
                    'invalid instruction record')
            address, size = int(fields[1], 16), int(fields[2])
            target = targets[-1]
            instructions = target['instructions']
            require(target['address'] <= address and address + size <= target['address'] + target['size']
                    and 1 <= size <= 15 and fields[3] in KINDS, 'invalid instruction extent/kind')
            require(not instructions or address >= instructions[-1]['address'] + instructions[-1]['size'],
                    'overlapping or unordered instructions')
            instructions.append({'address': address, 'size': size, 'kind': fields[3]})
            count += 1
            require(count <= MAX_INSTRUCTIONS, 'instruction budget exceeded')
        else:
            raise ValueError('unknown plan record')
    require(targets and offset == len(snapshot), 'snapshot coverage is incomplete')
    for target in targets:
        require(target['instructions'] and target['instructions'][0]['address'] == target['address'],
                'missing target entry instruction')
    return targets


def encode(targets):
    """Encode independently decoded instructions without rewriting original bytes."""
    snapshot = b''.join(item['code'] for item in targets)
    lines = ['ambrosia-batch-v1\t' + hashlib.sha256(snapshot).hexdigest()]
    offset = 0
    for target in targets:
        code = target['code']
        lines.append(f"F\t{target['address']:x}\t{offset}\t{len(code)}\t"
                     + hashlib.sha256(code).hexdigest())
        for instruction in target['instructions']:
            lines.append(f"I\t{instruction['address']:x}\t{instruction['size']}\t{instruction['kind']}")
        offset += len(code)
    plan = '\n'.join(lines) + '\n'
    parse(plan, snapshot)
    return plan, snapshot
