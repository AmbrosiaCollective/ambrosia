"""Prepare a private full-context function plan inside the original strict sandbox."""
import hashlib
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, '/packages')
from pe_inventory import fingerprint, open_image
from startup_graph import StartupGraph
from x64_flow import FlowDecoder


def admitted(node):
    if not node['instructions']:
        return False, 'no decoded instructions'
    for stop in node['stops']:
        if stop['reason'] != 'return':
            return False, 'incomplete flow: ' + stop['reason']
    if any(edge['kind'] != 'call' and edge['resolution'] != 'direct' for edge in node['edges']):
        return False, 'unresolved outgoing jump'
    if any(edge['kind'] == 'conditional' for edge in node['edges']):
        return False, 'conditional flow escapes extent'
    instructions = sorted(node['instructions'], key=lambda item: item['rva'])
    end = instructions[-1]['rva'] + instructions[-1]['size']
    if not 1 <= end - node['rva'] <= 4096:
        return False, 'body extent exceeds 4KiB'
    return True, None


def main():
    request = json.loads(Path(sys.argv[1]).read_text())
    path = Path('/src/game_scarlett_master.exe')
    if fingerprint(path) != request['input_sha256']:
        raise ValueError('focus input changed')
    image = open_image(path)
    decoder = FlowDecoder()
    try:
        graph = StartupGraph(image, decoder, max_nodes=128, max_instructions=8192, per_node=1024)
        if request.get('roots'):
            roots = request['roots']
            if not 1 <= len(roots) <= 32 or len(set(roots)) != len(roots):
                raise ValueError('invalid authored roots')
            nodes = [graph.node(root) for root in roots]
            pending = []
        else:
            result = graph.build()
            nodes, pending = result['nodes'], result['pending_rvas']
        targets = []
        held = []
        total_bytes = 0
        total_instructions = 0
        for node in nodes:
            valid, reason = admitted(node)
            if not valid:
                held.append({'rva': node['rva'], 'reason': reason})
                continue
            instructions = sorted(node['instructions'], key=lambda item: item['rva'])
            end = instructions[-1]['rva'] + instructions[-1]['size']
            count = end - node['rva']
            if len(targets) == 32 or total_bytes + count > 65536 or total_instructions + len(instructions) > 8192:
                held.append({'rva': node['rva'], 'reason': 'focus batch budget'})
                continue
            code = image.read_rva(node['rva'], count)
            targets.append({'rva': node['rva'], 'end_rva': end,
                            'code_sha256': hashlib.sha256(code).hexdigest(), 'extent_basis': node['boundary'],
                            'instructions': instructions, 'edges': node['edges'], 'data_rvas': node['data_rvas']})
            total_bytes += count
            total_instructions += len(instructions)
        if not targets:
            raise ValueError('no independently admitted focused bodies')
        if fingerprint(path) != request['input_sha256']:
            raise ValueError('focus input changed during decoding')
        plan = {'schema': 1, 'input_sha256': request['input_sha256'], 'targets': targets,
                'held': held, 'pending_rvas': pending, 'original_bytes': total_bytes,
                'instructions': total_instructions, 'independent_decoders': ['Capstone', 'LLVM18'],
                'target_executed': False, 'complete_dependency_graph': False}
        encoded = json.dumps(plan)
        if len(encoded.encode()) > 1024**2:
            raise ValueError('focus request exceeds 1MiB')
        print(encoded)
    finally:
        decoder.close()
        image.data.close()


if __name__ == '__main__':
    main()
