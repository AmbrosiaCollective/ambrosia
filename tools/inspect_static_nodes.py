"""Inspect explicitly bounded static dependency nodes without executing input."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, '/packages')
from pe_inventory import fingerprint, open_image
from startup_graph import StartupGraph
from x64_flow import FlowDecoder


def main():
    request = json.loads(Path(sys.argv[1]).read_text())
    roots = request['roots']
    if not 1 <= len(roots) <= 32 or len(set(roots)) != len(roots):
        raise ValueError('explicit node count exceeds bound')
    image_path = Path('/src/game_scarlett_master.exe')
    if fingerprint(image_path) != request['input_sha256']:
        raise ValueError('node inspection input differs')
    image = open_image(image_path)
    decoder = FlowDecoder()
    try:
        graph = StartupGraph(image, decoder, max_nodes=32, max_instructions=8192, per_node=1024)
        nodes = [graph.node(root) for root in roots]
        if fingerprint(image_path) != request['input_sha256']:
            raise ValueError('node inspection input changed')
        result = {'schema': 1, 'input_sha256': request['input_sha256'], 'nodes': nodes,
                  'independent_decoders': ['Capstone', 'LLVM18'], 'target_executed': False,
                  'semantic_signatures_verified': False}
        encoded = json.dumps(result)
        if len(encoded.encode()) > 7 * 1024**2:
            raise ValueError('node inspection output exceeds bound')
        print(encoded)
    finally:
        decoder.close()
        image.data.close()


if __name__ == '__main__':
    main()
