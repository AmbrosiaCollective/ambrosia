"""Bounded, read-only PE32+ function metadata reader; never maps executable pages."""
from dataclasses import dataclass
import hashlib
import mmap
from pathlib import Path
import struct


class InvalidImage(ValueError):
    pass


@dataclass(frozen=True)
class Section:
    rva: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    flags: int

    @property
    def executable(self):
        return bool(self.flags & 0x20000000)


@dataclass(frozen=True)
class FunctionRange:
    begin: int
    end: int
    unwind: int


class Image:
    """An immutable file view. RVAs must resolve to exactly one raw-backed section."""

    def __init__(self, data):
        self.data = data
        if len(data) > 256 * 1024 * 1024 or self.bytes(0, 2) != b'MZ':
            raise InvalidImage('invalid or oversized DOS image')
        pe = self.unpack('I', 0x3c)[0]
        if self.bytes(pe, 4) != b'PE\0\0':
            raise InvalidImage('invalid PE signature')
        machine, count, _, _, _, optional_size, _ = self.unpack('HHIIIHH', pe + 4)
        optional = pe + 24
        if machine != 0x8664 or not 1 <= count <= 96 or optional_size < 144:
            raise InvalidImage('requires bounded AMD64 PE32+ headers')
        self.bytes(optional, optional_size)
        if self.unpack('H', optional)[0] != 0x20b:
            raise InvalidImage('requires PE32+')
        self.image_base = self.unpack('Q', optional + 24)[0]
        self.image_size = self.unpack('I', optional + 56)[0]
        self.entry = self.unpack('I', optional + 16)[0]
        directories = self.unpack('I', optional + 108)[0]
        if directories < 4 or 112 + directories * 8 > optional_size:
            raise InvalidImage('invalid directory table')
        self.directories = [self.unpack('II', optional + 112 + index * 8)
                            for index in range(directories)]
        self.exception_rva, self.exception_size = self.unpack('II', optional + 112 + 3 * 8)
        self.sections = []
        table = optional + optional_size
        for index in range(count):
            base = table + index * 40
            self.bytes(base, 40)
            virtual_size, rva, raw_size, raw_offset = self.unpack('IIII', base + 8)
            flags = self.unpack('I', base + 36)[0]
            self.bytes(raw_offset, raw_size)
            if rva + max(virtual_size, raw_size) > self.image_size:
                raise InvalidImage('section exceeds virtual image')
            section = Section(rva, virtual_size, raw_offset, raw_size, flags)
            for previous in self.sections:
                if max(rva, previous.rva) < min(rva + max(virtual_size, raw_size),
                                               previous.rva + max(previous.virtual_size, previous.raw_size)):
                    raise InvalidImage('overlapping virtual sections')
            self.sections.append(section)

    def bytes(self, offset, size):
        if offset < 0 or size < 0 or offset + size > len(self.data):
            raise InvalidImage('file range outside image')
        return self.data[offset:offset + size]

    def unpack(self, format_string, offset):
        return struct.unpack('<' + format_string, self.bytes(offset, struct.calcsize('<' + format_string)))

    def section_for(self, rva, size):
        if rva < 0 or size <= 0 or rva + size > self.image_size:
            raise InvalidImage('invalid virtual range')
        matches = [section for section in self.sections
                   if section.rva <= rva and rva + size <= section.rva + section.raw_size]
        if len(matches) != 1:
            raise InvalidImage('virtual range is not uniquely raw-backed')
        return matches[0]

    def read_rva(self, rva, size):
        section = self.section_for(rva, size)
        return self.bytes(section.raw_offset + rva - section.rva, size)

    def functions(self):
        if not self.exception_rva or not self.exception_size:
            raise InvalidImage('no runtime-function table')
        if self.exception_size % 12 or self.exception_size > 16 * 1024 * 1024:
            raise InvalidImage('invalid runtime-function table size')
        data = self.read_rva(self.exception_rva, self.exception_size)
        result = []
        previous_begin = -1
        for offset in range(0, len(data), 12):
            begin, end, unwind = struct.unpack_from('<III', data, offset)
            if begin <= previous_begin or end <= begin:
                raise InvalidImage('unordered or empty runtime-function range')
            if not self.section_for(begin, end - begin).executable:
                raise InvalidImage('runtime-function range is not executable')
            self.read_rva(unwind, 4)
            result.append(FunctionRange(begin, end, unwind))
            previous_begin = begin
        return result


def fingerprint(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or not 1 <= path.stat().st_size <= 256 * 1024 * 1024:
        raise InvalidImage('input must be a bounded regular file')
    hasher = hashlib.sha256()
    with path.open('rb') as stream:
        while chunk := stream.read(1024 * 1024):
            hasher.update(chunk)
    return hasher.hexdigest()


def open_image(path):
    stream = Path(path).open('rb')
    try:
        mapped = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
    finally:
        stream.close()
    try:
        return Image(mapped)
    except Exception:
        mapped.close()
        raise
