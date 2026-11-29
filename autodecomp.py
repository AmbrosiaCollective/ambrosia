"""Explicit local pipeline control. No operation defaults to starting a campaign."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from autonomy.configuration import load
from autonomy.controller import execute, prepare
from autonomy.records import public_summary, read_json, Refused


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest='operation', required=True)
    for name in ('prepare', 'status', 'run'):
        command = subcommands.add_parser(name)
        command.add_argument('--config', type=Path, required=True)
        if name == 'run':
            command.add_argument('--ready', type=Path, required=True)
            command.add_argument('--execute', action='store_true')
            command.add_argument('--resume', action='store_true')
    args = parser.parse_args()
    try:
        if args.operation == 'prepare':
            result = prepare(ROOT, args.config)
        elif args.operation == 'status':
            config, _ = load(args.config)
            path = Path(config['campaign']) / 'state.json'
            result = public_summary(read_json(path)['jobs']) if path.exists() else {'started': False}
            result['execution_enabled'] = config['execution_enabled']
        else:
            result = execute(ROOT, args.config, args.ready, args.execute, args.resume)
        print(json.dumps(result, sort_keys=True))
        return 1 if result.get('states', {}).get('failed', 0) else 0
    except (Refused, OSError, ValueError, KeyError) as error:
        # Diagnostic details go into private files when running a campaign.
        reason = str(error) if isinstance(error, Refused) else 'private_input_or_state_error'
        print(json.dumps({'refused': True, 'error_type': type(error).__name__, 'reason': reason}), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
