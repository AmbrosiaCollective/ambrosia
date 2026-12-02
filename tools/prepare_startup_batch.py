"""Prepare private static snapshots inside the original strict analysis sandbox."""
import base64
import json
from pathlib import Path
import sys

sys.path.insert(0, '/review')
sys.path.insert(0, '/review/tools')
sys.path.insert(0, '/packages')
from autonomy.batch_plan import encode
from pe_inventory import fingerprint, open_image
from startup_graph import StartupGraph
from x64_flow import FlowDecoder


def main():
    request = json.loads(Path('/review/request.json').read_text())
    path = Path('/src/game_scarlett_master.exe')
    if fingerprint(path) != request['input_sha256']:
        raise ValueError('original input identity changed')
    roots = request['targets']
    if not isinstance(roots, list) or not 1 <= len(roots) <= 32 or len(set(roots)) != len(roots):
        raise ValueError('invalid target count')
    image = open_image(path)
    decoder = FlowDecoder()
    targets, nodes, held = [], [], []
    try:
        graph = StartupGraph(image, decoder, max_nodes=32, max_instructions=8192, per_node=1024)
        for root in roots:
            if type(root) is not int or not 0 <= root < 2**32:
                raise ValueError('invalid target RVA')
            node = graph.node(root)
            nodes.append(node)
            invalid_stops = []
            for stop in node['stops']:
                if stop['reason'] in ('return', 'range_boundary'):
                    continue
                opcode = image.read_rva(stop['rva'], 2)
                if stop['reason'] == 'unsupported_control' and (
                        opcode[:1] == b'\xcc' or opcode == b'\x0f\x0b'):
                    continue
                invalid_stops.append(stop)
            instructions = sorted(node['instructions'], key=lambda row: row['rva'])
            if invalid_stops or not instructions:
                held.append({'rva': root, 'reason': 'incomplete or unsupported instruction flow'})
                continue
            end = instructions[-1]['rva'] + instructions[-1]['size']
            if not 1 <= end - root <= 4096:
                held.append({'rva': root, 'reason': 'target exceeds per-body byte bound'})
                continue
            code = image.read_rva(root, end - root)
            steps = []
            for instruction in instructions:
                offset = instruction['rva'] - root
                decoded = decoder.decode(code[offset:offset + 15], image.image_base + instruction['rva'])
                if decoded['size'] != instruction['size']:
                    raise ValueError('repeat instruction identity mismatch')
                kind = 'normal' if decoded['kind'] == 'ordinary' else decoded['kind']
                if kind == 'unsupported_control' and (code[offset:offset + 1] == b'\xcc'
                        or code[offset:offset + 2] == b'\x0f\x0b'):
                    kind = 'trap'
                steps.append({'address': image.image_base + instruction['rva'],
                              'size': decoded['size'], 'kind': kind})
            targets.append({'address': image.image_base + root, 'code': code, 'instructions': steps})
        plan, snapshot = encode(targets)
        if fingerprint(path) != request['input_sha256']:
            raise ValueError('input changed during analysis')
        result = {'input_sha256': request['input_sha256'], 'nodes': nodes, 'held': held,
                  'plan': plan, 'snapshot_base64': base64.b64encode(snapshot).decode('ascii'),
                  'snapshot_bytes': len(snapshot), 'selected': len(targets),
                  'game_code_executed': False, 'dynamic_coverage': False}
        output = json.dumps(result)
        if len(output) > 7 * 1024**2:
            raise ValueError('static result exceeds output bound')
        print(output)
    finally:
        decoder.close()
        image.data.close()


if __name__ == '__main__':
    main()
