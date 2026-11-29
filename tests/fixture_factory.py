"""Construct tiny authored PE and C++ inputs for end-to-end qualification."""
import hashlib
from pathlib import Path
import struct


def create(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, mode=0o700)
    data = bytearray(2048)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3c, 128)
    data[128:132] = b'PE\0\0'
    struct.pack_into('<HHIIIHH', data, 132, 0x8664, 2, 0, 0, 0, 240, 0x22)
    optional = 152
    struct.pack_into('<H', data, optional, 0x20b)
    struct.pack_into('<I', data, optional + 16, 0x1000)
    struct.pack_into('<Q', data, optional + 24, 0x140000000)
    struct.pack_into('<II', data, optional + 32, 0x1000, 0x200)
    struct.pack_into('<II', data, optional + 56, 0x3000, 0x200)
    struct.pack_into('<H', data, optional + 68, 3)
    struct.pack_into('<QQQQ', data, optional + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into('<I', data, optional + 108, 16)
    struct.pack_into('<II', data, optional + 112 + 24, 0x2000, 24)
    table = optional + 240
    data[table:table + 8] = b'.text\0\0\0'
    data[table + 40:table + 48] = b'.pdata\0\0'
    struct.pack_into('<IIII', data, table + 8, 512, 0x1000, 512, 512)
    struct.pack_into('<I', data, table + 36, 0x60000020)
    struct.pack_into('<IIII', data, table + 48, 512, 0x2000, 512, 1024)
    struct.pack_into('<I', data, table + 76, 0x40000040)
    struct.pack_into('<III', data, 1024, 0x1000, 0x1003, 0x2040)
    struct.pack_into('<III', data, 1036, 0x1010, 0x1015, 0x2044)
    data[512:515] = b'\x31\xc0\xc3'
    data[528:533] = b'\x90\x90\x31\xc0\xc3'
    data[1088:1096] = b'\x01\x00\x00\x00' * 2
    image = directory / 'fixture.exe'
    image.write_bytes(data)
    source = directory / 'source'
    source.mkdir()
    (source / 'recovered.cpp').write_text('extern "C" unsigned recovered_zero() { return 0; }\n'
        'extern "C" unsigned negative_one() { return 1; }\n', encoding='utf-8', newline='\n')
    (source / 'abi_bridge.cpp').write_text('using Leaf = unsigned (__attribute__((ms_abi)) *)();\n'
        'extern "C" unsigned call_original(void* code) { return reinterpret_cast<Leaf>(code)(); }\n',
        encoding='utf-8', newline='\n')
    target = {'input_sha256': hashlib.sha256(data).hexdigest(), 'rva': 0x1000, 'size': 3,
              'code_sha256': hashlib.sha256(data[512:515]).hexdigest(),
              'instructions': ['xor\teax, eax', 'ret']}
    return image, source, target
