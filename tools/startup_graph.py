"""Bounded static startup dependencies. Output contains private binary-derived records."""
import argparse
from bisect import bisect_right
from collections import Counter, deque
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent))
if Path('/packages/capstone').is_dir():
    sys.path.insert(0, '/packages')
from pe_inventory import InvalidImage, fingerprint, open_image
from pe_startup import callback_table, directory, executable, import_slots, startup_roots
from x64_flow import FlowDecoder


class StartupGraph:
    def __init__(self, image, decoder, max_nodes=128, max_instructions=8192,
                 per_node=512):
        if not 1 <= max_nodes <= 256 or not 1 <= max_instructions <= 32768:
            raise ValueError('graph budget outside reviewed bounds')
        if not 1 <= per_node <= 4096:
            raise ValueError('node budget outside reviewed bounds')
        self.image = image
        self.decoder = decoder
        self.max_nodes = max_nodes
        self.max_instructions = max_instructions
        self.per_node = per_node
        self.ranges = image.functions() if image.exception_size else []
        self.starts = [item.begin for item in self.ranges]
        self.maximum_ends = []
        end = 0
        for item in self.ranges:
            end = max(end, item.end)
            self.maximum_ends.append(end)
        self.imports = import_slots(image)
        self.instructions = 0

    def extent(self, rva):
        section = self.image.section_for(rva, 1)
        if not section.executable:
            raise InvalidImage('graph target is not executable')
        index = bisect_right(self.starts, rva) - 1
        if index > 0 and self.maximum_ends[index - 1] > rva:
            raise InvalidImage('ambiguous overlapping unwind ranges')
        if index >= 0 and rva < self.ranges[index].end:
            return self.ranges[index].end, 'unwind_range'
        next_start = self.starts[index + 1] if index + 1 < len(self.starts) else self.image.image_size
        return min(rva + 256, section.rva + section.raw_size, next_start), 'bounded_unwindless'

    def node(self, root):
        end, boundary = self.extent(root)
        pending = deque([root])
        instructions = {}
        occupied = {}
        edges = []
        stops = []
        data_references = set()
        while pending:
            cursor = pending.popleft()
            while root <= cursor < end:
                if cursor in instructions:
                    break
                if cursor in occupied:
                    stops.append({'rva': cursor, 'reason': 'overlapping_instruction_boundaries'})
                    break
                if len(instructions) >= self.per_node or self.instructions >= self.max_instructions:
                    stops.append({'rva': cursor, 'reason': 'instruction_budget'})
                    pending.clear()
                    break
                try:
                    decoded = self.decoder.decode(self.image.read_rva(cursor, min(15, end - cursor)),
                                                  self.image.image_base + cursor)
                except (ValueError, InvalidImage) as error:
                    stops.append({'rva': cursor, 'reason': type(error).__name__})
                    break
                following = cursor + decoded['size']
                if following > end or any(offset in occupied for offset in range(cursor, following)):
                    stops.append({'rva': cursor, 'reason': 'overlapping_instruction_boundaries'})
                    break
                instructions[cursor] = {'rva': cursor, 'size': decoded['size'], 'text': decoded['text']}
                for offset in range(cursor, following):
                    occupied[offset] = cursor
                self.instructions += 1
                data_references.update(address - self.image.image_base
                    for address in decoded['data_addresses']
                    if self.image.image_base <= address < self.image.image_base + self.image.image_size)
                kind = decoded['kind']
                if kind in ('call', 'jump', 'conditional'):
                    target = decoded.get('target_address')
                    target_rva = target - self.image.image_base if target is not None else None
                    if target_rva is not None and kind != 'call' and root <= target_rva < end:
                        pending.append(target_rva)
                    else:
                        edge = {'at': cursor, 'kind': kind}
                        if target_rva is not None:
                            edge['target_rva'] = target_rva
                            edge['resolution'] = 'direct' if executable(self.image, target_rva) else 'invalid_target'
                        elif 'slot_address' in decoded:
                            slot = decoded['slot_address'] - self.image.image_base
                            edge['slot_rva'] = slot
                            if slot in self.imports:
                                edge['resolution'] = 'named_import'
                                edge['import'] = self.imports[slot]
                            else:
                                edge['resolution'] = 'unresolved_memory'
                        else:
                            edge['resolution'] = 'unresolved_indirect'
                        edges.append(edge)
                    if kind == 'jump':
                        break
                if kind in ('return', 'unsupported_control'):
                    stops.append({'rva': cursor, 'reason': kind})
                    break
                cursor = following
            else:
                stops.append({'rva': cursor, 'reason': 'range_boundary'})
        return {'rva': root, 'end_rva': end, 'boundary': boundary,
                'instructions': list(instructions.values()), 'edges': edges,
                'stops': stops, 'data_rvas': sorted(data_references)}

    def build(self, callback_tables=()):
        if len(callback_tables) > 16:
            raise ValueError('too many reviewed callback tables')
        roots = startup_roots(self.image)
        for begin, end in callback_tables:
            roots.extend(callback_table(self.image, begin, end))
        pending = deque(dict.fromkeys(item['rva'] for item in roots))
        requested = set(pending)
        nodes = []
        while pending and len(nodes) < self.max_nodes and self.instructions < self.max_instructions:
            root = pending.popleft()
            try:
                node = self.node(root)
            except InvalidImage as error:
                node = {'rva': root, 'instructions': [], 'edges': [],
                        'stops': [{'rva': root, 'reason': str(error)}]}
            nodes.append(node)
            for edge in node['edges']:
                if edge['resolution'] == 'direct' and edge['target_rva'] not in requested:
                    requested.add(edge['target_rva'])
                    pending.append(edge['target_rva'])
        resolutions = Counter(edge['resolution'] for node in nodes for edge in node['edges'])
        return {'schema': 1, 'format': 'pe32plus', 'architecture': 'amd64', 'roots': roots,
                'nodes': nodes, 'pending_rvas': list(pending), 'imports': list(self.imports.values()),
                'summary': {'roots': len(roots), 'nodes_analyzed': len(nodes),
                    'instructions_checked': self.instructions, 'pending_nodes': len(pending),
                    'edge_resolutions': dict(resolutions), 'game_code_executed': False,
                    'dynamic_startup_coverage': False, 'complete_dependency_graph': False,
                    'delay_import_directory_present': bool(directory(self.image, 13)[0]),
                    'table_callback_roots': sum(item['kind'] == 'table_callback' for item in roots),
                    'budgets': {'nodes': self.max_nodes, 'instructions': self.max_instructions,
                                'instructions_per_node': self.per_node}}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('sha256')
    parser.add_argument('--nodes', type=int, default=128)
    parser.add_argument('--instructions', type=int, default=8192)
    parser.add_argument('--per-node', type=int, default=512)
    parser.add_argument('--callback-table', action='append', default=[],
                        help='Reviewed BEGIN_RVA:END_RVA pointer array; private target metadata')
    args = parser.parse_args()
    if fingerprint(args.image) != args.sha256:
        raise ValueError('input fingerprint mismatch')
    image = open_image(args.image)
    decoder = FlowDecoder()
    try:
        tables = []
        for value in args.callback_table:
            begin, end = value.split(':')
            tables.append((int(begin, 0), int(end, 0)))
        graph = StartupGraph(image, decoder, args.nodes, args.instructions, args.per_node).build(tables)
        graph['input_sha256'] = args.sha256
        if fingerprint(args.image) != args.sha256:
            raise ValueError('input changed during analysis')
        output = json.dumps(graph, sort_keys=True)
        if len(output.encode('utf-8')) > 7 * 1024 * 1024:
            raise ValueError('graph exceeds private output budget')
        print(output)
    finally:
        decoder.close()
        image.data.close()


if __name__ == '__main__':
    main()
