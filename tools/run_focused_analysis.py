"""Explicit isolated focused full-program pass; no campaign or scheduler."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from autonomy.focused import run_stage
from autonomy.records import read_json


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('toolkit', 'bundle', 'origin', 'plan', 'state', 'bridge', 'toolchain'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--module', required=True)
    parser.add_argument('--label', required=True)
    parser.add_argument('--mode', choices=('--self-check', 'focus', 'inspect'), required=True)
    parser.add_argument('--minimum', type=int, default=1)
    parser.add_argument('--bridge-sha256', required=True)
    parser.add_argument('--omission', choices=('script', 'request'))
    args = parser.parse_args()
    result = run_stage(ROOT, args.toolkit.resolve(strict=True), read_json(args.bundle), args.module, args.origin,
                       read_json(args.plan), args.state.resolve(), args.label, args.mode, args.bridge,
                       args.bridge_sha256, args.toolchain, minimum=args.minimum, omission=args.omission)
    print(json.dumps(result, sort_keys=True))
    return 0 if result['accepted'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
