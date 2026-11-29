"""Independent instruction-boundary check inside the strict, threadless profile."""
import hashlib
import base64
import json
from pathlib import Path
import sys

sys.path.insert(0, '/review/tools')
sys.path.insert(0, '/packages')
from pe_inventory import fingerprint, open_image
from llvm_decode import Decoder
from capstone import Cs, CS_ARCH_X86, CS_MODE_64


def main():
    private = Path('/review/work/private')
    manifest = json.loads((private / 'target.json').read_text())
    image_path = Path('/src/game_scarlett_master.exe')
    if fingerprint(image_path) != manifest['input_sha256']:
        raise RuntimeError('input fingerprint mismatch')
    image = open_image(image_path)
    decoder = Decoder()
    try:
        matches = [item for item in image.functions()
                   if item.begin == manifest['rva'] and item.end - item.begin == manifest['size']]
        if len(matches) != 1 or not 1 <= manifest['size'] <= 4096:
            raise RuntimeError('reviewed runtime boundary mismatch')
        code = image.read_rva(manifest['rva'], manifest['size'])
        if hashlib.sha256(code).hexdigest() != manifest['code_sha256']:
            raise RuntimeError('target bytes changed')
        address = image.image_base + manifest['rva']
        llvm = decoder.decode(code, address)
        capstone = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, address))
        first = [(item['offset'], item['size'], item['text'].split()[0]) for item in llvm]
        second = [(item.address - address, item.size, item.mnemonic) for item in capstone]
        if first != second or sum(item.size for item in capstone) != len(code):
            raise RuntimeError('independent instruction decoders disagree')
        if [item['text'] for item in llvm] != manifest['instructions']:
            raise RuntimeError('instructions differ from reviewed manifest')
        if any(item.mnemonic.startswith(('call', 'j', 'loop', 'sys', 'int')) for item in capstone):
            raise RuntimeError('control transfer outside the admitted leaf domain')
        if not capstone or capstone[-1].mnemonic != 'ret':
            raise RuntimeError('target is not return terminated')
        print(json.dumps({'independent_decoders_agree': True, 'reviewed_target_matches': True,
                          'instruction_count': len(capstone), 'game_code_executed': False,
                          'code_base64': base64.b64encode(code).decode('ascii'),
                          'virtual_address': address, 'input_sha256': manifest['input_sha256']}))
    finally:
        decoder.close()
        image.data.close()


if __name__ == '__main__':
    main()
