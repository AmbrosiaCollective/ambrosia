"""Static PE startup roots and named import slots; never resolve or execute imports."""
from pe_inventory import InvalidImage


def directory(image, index):
    if index >= len(image.directories):
        return 0, 0
    rva, size = image.directories[index]
    if bool(rva) != bool(size):
        raise InvalidImage('incomplete data directory')
    return rva, size


def executable(image, rva):
    try:
        return image.section_for(rva, 1).executable
    except InvalidImage:
        return False


def integer(image, rva, size):
    return int.from_bytes(image.read_rva(rva, size), 'little')


def string(image, rva):
    section = image.section_for(rva, 1)
    available = min(512, section.rva + section.raw_size - rva)
    data = image.read_rva(rva, available)
    end = data.find(b'\0')
    if end < 1:
        raise InvalidImage('empty or unterminated import name')
    try:
        return data[:end].decode('ascii')
    except UnicodeDecodeError as error:
        raise InvalidImage('non-ASCII import name') from error


def startup_roots(image):
    roots = []
    if image.entry:
        if not executable(image, image.entry):
            raise InvalidImage('entry point is not raw-backed executable code')
        roots.append({'kind': 'entry', 'rva': image.entry})
    rva, size = directory(image, 9)
    if not rva:
        return roots
    if size < 40 or size > 4096:
        raise InvalidImage('invalid TLS directory extent')
    image.read_rva(rva, size)
    callbacks = integer(image, rva + 24, 8)
    if not callbacks:
        return roots
    if callbacks < image.image_base or callbacks - image.image_base >= image.image_size:
        raise InvalidImage('TLS callback table outside image')
    table = callbacks - image.image_base
    for index in range(129):
        address = integer(image, table + index * 8, 8)
        if not address:
            return roots
        if index == 128 or address < image.image_base:
            raise InvalidImage('TLS callback list exceeds bounds')
        target = address - image.image_base
        if not executable(image, target):
            raise InvalidImage('TLS callback is not executable')
        roots.append({'kind': 'tls_callback', 'rva': target})
    raise InvalidImage('unterminated TLS callback list')


def callback_table(image, begin, end):
    if begin < 0 or end < begin or (end - begin) % 8 or end - begin > 4096 * 8:
        raise InvalidImage('callback table outside bounded pointer-array domain')
    if begin == end:
        return []
    section = image.section_for(begin, end - begin)
    if section.executable or not section.flags & 0x40000000:
        raise InvalidImage('callback table must be readable nonexecuting data')
    roots = []
    for slot in range(begin, end, 8):
        address = integer(image, slot, 8)
        if not address:
            continue
        target = address - image.image_base
        if not executable(image, target):
            raise InvalidImage('callback table contains a non-code pointer')
        roots.append({'kind': 'table_callback', 'rva': target, 'slot_rva': slot})
    return roots


def import_slots(image):
    rva, size = directory(image, 1)
    if not rva:
        return {}
    if not 20 <= size <= 1024 * 1024:
        raise InvalidImage('import directory outside bounds')
    image.read_rva(rva, size)
    slots = {}
    for offset in range(0, size - 19, 20):
        descriptor = image.read_rva(rva + offset, 20)
        fields = [int.from_bytes(descriptor[index:index + 4], 'little')
                  for index in range(0, 20, 4)]
        if not any(fields):
            return slots
        original, _, _, name, first = fields
        if not name or not first:
            raise InvalidImage('incomplete import descriptor')
        library = string(image, name)
        lookup = original or first
        for index in range(8193):
            thunk = integer(image, lookup + index * 8, 8)
            if not thunk:
                break
            if index == 8192 or len(slots) >= 16384:
                raise InvalidImage('import slot budget exceeded')
            slot = first + index * 8
            image.read_rva(slot, 8)
            if slot in slots:
                raise InvalidImage('overlapping import slots')
            if thunk & (1 << 63):
                if thunk & ~((1 << 63) | 0xffff):
                    raise InvalidImage('invalid ordinal import')
                symbol = {'ordinal': thunk & 0xffff}
            else:
                if thunk >= image.image_size:
                    raise InvalidImage('import name outside image')
                image.read_rva(thunk, 2)
                symbol = {'name': string(image, thunk + 2)}
            slots[slot] = {'library': library, **symbol}
        else:
            raise InvalidImage('unterminated import thunk table')
    raise InvalidImage('unterminated import descriptor table')
