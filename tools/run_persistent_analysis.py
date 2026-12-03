"""Explicit foreground stage for the isolated persistent whole-module service."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from autonomy.records import read_json, require, sha256
from autonomy.whole_module import run_stage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--toolkit', type=Path, required=True)
    parser.add_argument('--bundle', type=Path, required=True)
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--label', required=True)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument('--module')
    selection.add_argument('--batch', action='store_true')
    parser.add_argument('--batch-start', type=int, default=0)
    parser.add_argument('--batch-count', type=int, default=64)
    parser.add_argument('--mode', choices=('--self-check', 'import', 'analyze', 'inspect'), required=True)
    parser.add_argument('--bridge', type=Path, required=True)
    parser.add_argument('--bridge-sha256', required=True)
    parser.add_argument('--toolchain-receipt', type=Path, required=True)
    parser.add_argument('--expectations', type=Path)
    parser.add_argument('--analysis-seconds', type=int, default=60)
    parser.add_argument('--wall-seconds', type=int, default=1200)
    parser.add_argument('--omission', choices=('script', 'request'))
    parser.add_argument('--large-db', action='store_true')
    parser.add_argument('--long-import', action='store_true')
    parser.add_argument('--interrupt-probe', action='store_true')
    args = parser.parse_args()
    require(args.toolchain_receipt.is_file(), 'verified toolchain receipt required')
    bundle = read_json(args.bundle)
    expectations = read_json(args.expectations) if args.expectations else None
    result = run_stage(ROOT, args.toolkit.resolve(strict=True), bundle, args.module,
                       args.state.resolve(), args.label, args.mode,
                       args.bridge, args.bridge_sha256, args.toolchain_receipt,
                       expectations=expectations, seconds=args.analysis_seconds,
                       wall=args.wall_seconds, omission=args.omission, large_db=args.large_db,
                       batch_start=args.batch_start, batch_count=args.batch_count, interrupt_probe=args.interrupt_probe, long_import=args.long_import)
    print(json.dumps(result, sort_keys=True))
    return 0 if result['accepted'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
