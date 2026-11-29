"""Harmless authored XOR/RET fixture: real adapter wiring, no retail code."""
import ctypes
import hashlib
import json
from pathlib import Path


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


private = Path('/review/work/private')
record = json.loads((private / 'build-final/build.json').read_text())
target = json.loads((private / 'target.json').read_text())
assert record['inputs_unchanged'] and all(item['returncode'] == 0 for item in record['results'])
assert digest(private / 'build-final/probe.so') == record['artifact_sha256']
assert {name: digest(private / 'recovery-source' / name) for name in record['source_sha256']} == record['source_sha256']
assert digest(Path('/src/game_scarlett_master.exe')) == target['input_sha256']
code = b'\x31\xc0\xc3'  # Hand-authored xor eax,eax; ret. No title bytes.
assert hashlib.sha256(code).hexdigest() == target['code_sha256']
library = ctypes.CDLL(str(private / 'build-final/probe.so'))
for name in ('call_original', 'recovered_zero', 'negative_one'):
    function = getattr(library, name)
    function.restype = ctypes.c_uint32
library.call_original.argtypes = [ctypes.c_void_p]
library.recovered_zero.argtypes = []
library.negative_one.argtypes = []
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int,
                      ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mmap.restype = ctypes.c_void_p
libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
page = libc.mmap(None, 4096, 3, 0x22, -1, 0)
assert page not in (None, ctypes.c_void_p(-1).value)
try:
    ctypes.memmove(page, code, len(code))
    assert libc.mprotect(page, 4096, 5) == 0
    regions = [line.split() for line in Path('/proc/self/maps').read_text().splitlines()]
    assert [row[1] for row in regions if int(row[0].split('-')[0], 16) <= page < int(row[0].split('-')[1], 16)] == ['r-xp']
    for _ in range(8):
        assert library.call_original(page) == library.recovered_zero() == 0
        assert library.negative_one() == 1
    print(json.dumps({'differential_cases': 8, 'mismatches': 0,
        'negative_control_mismatches': 8, 'original_leaf_executed': True,
        'full_game_executed': False, 'code_page_private_rx': True,
        'simultaneous_wx_requested': False, 'authored_synthetic_fixture': True}))
finally:
    assert libc.munmap(page, 4096) == 0
