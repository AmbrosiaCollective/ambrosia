"""Independently inspect authored PE fixtures; never load or execute their code."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent))
from llvm_decode import Decoder
from pe_inventory import Image
from phase0_inventory import pe_metadata


def main():
    root = Path(sys.argv[1])
    build = json.loads((root / 'build.json').read_text())
    assert build['inputs_unchanged'] and not build['outputs_executed'] and len(build['artifacts']) == 2
    records = {}
    decoder = Decoder()
    try:
        for artifact in build['artifacts']:
            path = root / artifact['name']
            data = path.read_bytes()
            assert len(data) == artifact['bytes'] and hashlib.sha256(data).hexdigest() == artifact['sha256']
            metadata = pe_metadata(data)
            assert metadata['architecture'] == 'AMD64' and metadata['code_kind'] == 'native'
            records[artifact['name']] = {'artifact': artifact, 'metadata': metadata}
        engine_path = root / 'fixture_engine.exe'
        image = Image(engine_path.read_bytes())
        engine = records['fixture_engine.exe']['metadata']
        exports = {name: entry['rva'] for entry in engine['exports'] for name in entry['names']}
        assert {'FixtureEntry', 'FixtureDispatch', 'FixtureTlsCallback', 'FixtureValue',
                'FixturePointer', 'FixtureCleanupCount', 'FixtureTlsValue'} <= set(exports)
        assert image.read_rva(exports['FixtureValue'], 4) == bytes.fromhex('78563412')
        pointer = int.from_bytes(image.read_rva(exports['FixturePointer'], 8), 'little')
        assert pointer == image.image_base + exports['FixtureValue']
        assert {'FixtureMayFail', '__CxxFrameHandler3'} <= {entry.get('name') for entry in engine['imports']}
        assert {entry['library'].lower() for entry in engine['imports']} == {'fixture_support.dll'}
        assert any(root['kind'] == 'tls_callback' and root['rva'] == exports['FixtureTlsCallback']
                   for root in engine['roots'])
        function = next(item for item in image.functions() if item.begin == exports['FixtureDispatch'])
        flags = image.read_rva(function.unwind, 1)[0] >> 3
        assert flags & 3, 'fixture has no compiler-emitted exception handler'
        decoded = decoder.decode(image.read_rva(function.begin, function.end - function.begin),
                                 image.image_base + function.begin)
        assert any(row['text'].startswith('call') and '[' in row['text'] and 'rip' not in row['text']
                   for row in decoded), 'fixture has no indirect virtual call'
        crt = next(section for section in engine['sections'] if section['name'] == '.CRT')
        roots = []
        for offset in range(0, crt['virtual_bytes'] - 7, 8):
            address = int.from_bytes(image.read_rva(crt['rva'] + offset, 8), 'little')
            if address:
                target = address - image.image_base
                assert image.section_for(target, 1).executable
                roots.append(target)
        assert any(target != exports['FixtureTlsCallback'] for target in roots), 'missing dynamic constructor'
        expectations = {
            'schema': 1, 'functions': [{'name': name, 'rva': exports[name]}
                for name in ('FixtureEntry', 'FixtureDispatch', 'FixtureTlsCallback')],
            'data': [{'name': 'FixtureValue', 'rva': exports['FixtureValue'], 'hex': '78563412'},
                     {'name': 'FixturePointer', 'rva': exports['FixturePointer'],
                      'hex': pointer.to_bytes(8, 'little').hex()}],
            'constructor_roots': roots, 'tls_roots': [root for root in engine['roots'] if root['kind'] == 'tls_callback'],
            'exception_flags': flags, 'independent_dispatch_instructions': decoded,
            'prototype': {'name': 'FixtureDispatch', 'return_type': 'int', 'parameters': ['void*', 'int']}}
        print(json.dumps({'qualified': True, 'records': records, 'expectations': expectations,
                          'fixture_code_executed': False}, sort_keys=True))
    finally:
        decoder.close()


if __name__ == '__main__':
    main()
