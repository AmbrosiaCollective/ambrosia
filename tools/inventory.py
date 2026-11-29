"""Private function inventory. All per-function output must stay outside Git."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent))
from pe_inventory import fingerprint, open_image
from llvm_decode import Decoder


def main():
    if len(sys.argv) != 3 or len(sys.argv[2]) != 64:
        raise SystemExit('usage: inventory.py IMAGE EXPECTED_SHA256')
    digest = fingerprint(sys.argv[1])
    if digest != sys.argv[2]:
        raise SystemExit('input fingerprint mismatch')
    image = open_image(sys.argv[1])
    decoder = Decoder()
    try:
        functions = image.functions()
        sizes = Counter()
        candidates = []
        failed = 0
        inspected = 0
        for function in functions:
            size = function.end - function.begin
            bucket = '1-16' if size <= 16 else '17-64' if size <= 64 else '65-256' if size <= 256 else '257+'
            sizes[bucket] += 1
            # An unwind range is a candidate boundary, not proof of an independent function.
            if not 4 <= size <= 48 or len(candidates) >= 160 or inspected >= 8192:
                continue
            inspected += 1
            try:
                instructions = decoder.decode(image.read_rva(function.begin, size),
                                              image.image_base + function.begin)
            except ValueError:
                failed += 1
                continue
            mnemonics = [item['text'].split()[0] for item in instructions]
            if mnemonics[-1] != 'ret' or any(word.startswith(('call', 'j', 'loop')) for word in mnemonics):
                continue
            candidates.append({'rva': function.begin, 'size': size,
                               'unwind': function.unwind, 'instructions': instructions,
                               'sha256': hashlib.sha256(image.read_rva(function.begin, size)).hexdigest()})
        print(json.dumps({'summary': {'input_hash_matches': True, 'section_count': len(image.sections),
            'runtime_function_ranges': len(functions), 'range_sizes': sizes,
            'decoded_short_candidates': len(candidates), 'decode_failures': failed,
            'short_ranges_inspected': inspected, 'short_decode_budget': 8192,
            'game_code_executed': False, 'leaf_functions_without_unwind_omitted': True},
            'private_candidates': candidates}, sort_keys=True))
    finally:
        decoder.close()
        image.data.close()


if __name__ == '__main__':
    main()
