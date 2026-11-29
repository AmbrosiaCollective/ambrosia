"""Prepare disabled private records from inspected existing inputs; launches nothing."""
import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from autonomy.records import atomic_json, require, sha256

TOOLKIT_MANIFEST = 'fa9d64fc12dde59c2a3b5dc8e15c66a0557a584c3ace0ddfc666f2b2afcb1f69'


def pins(toolkit, workspace):
    toolkit = Path(toolkit).resolve(strict=True)
    workspace = Path(workspace).resolve(strict=True)
    manifest_path = toolkit / '_provenance/integrity.json'
    require(sha256(manifest_path) == TOOLKIT_MANIFEST, 'bundled toolkit manifest changed')
    manifest = json.loads(manifest_path.read_text())
    files = {str(manifest_path): TOOLKIT_MANIFEST}
    links = {}
    prefixes = ('ghidra/app/', '_runtime/java/', '_runtime/python/capstone/')
    total = 0
    for name, record in manifest['files'].items():
        if not name.startswith(prefixes):
            continue
        path = toolkit / name
        if 'symlink' in record:
            require(path.is_symlink() and os.readlink(path) == record['symlink']
                    and path.resolve(strict=True).is_relative_to(toolkit), 'bundled symlink identity changed')
            links[str(path)] = record['symlink']
            files[str(path)] = sha256(path)
            continue
        require(path.is_file() and path.stat().st_size == record['bytes']
                and sha256(path) == record['sha256'], 'bundled tool differs from recorded provenance')
        files[str(path)] = record['sha256']
        total += record['bytes']
    for path in (workspace / 'scripts/isolation_bootstrap.py',
                 workspace / 'scripts/run_isolated.py',
                 workspace / 'scripts/build_native_isolated.py',
                 Path('/usr/bin/bwrap'), Path('/usr/bin/g++'),
                 Path('/usr/lib/llvm-18/lib/libLLVM.so'),
                 Path('/usr/lib/x86_64-linux-gnu/libseccomp.so.2')):
        files[str(path)] = sha256(path)
    return {'schema': 1, 'files': files, 'links': links, 'toolkit_bytes_verified': total, 'download_bytes': 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--workspace', type=Path, required=True)
    parser.add_argument('--toolkit', type=Path, required=True)
    parser.add_argument('--future-root', type=Path)
    args = parser.parse_args()
    future = (args.future_root or ROOT).resolve()
    output = ROOT / 'work/private/autonomy'
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    require(not (output / 'config.json').exists(), 'disabled configuration already exists')
    original = future / 'work/private'
    target = original / 'target.json'
    harness = original / 'validate_recovery.py'
    source = original / 'recovery-source'
    registry = {'schema': 1, 'cases': [{'id': 'reviewed-leaf-001', 'reviewed': True,
        'target': str(target), 'target_sha256': sha256(target),
        'harness': str(harness), 'harness_sha256': sha256(harness),
        'source': str(source), 'source_sha256': {name: sha256(source / name)
            for name in ('recovered.cpp', 'abi_bridge.cpp')}}]}
    atomic_json(output / 'registry.json', registry)
    toolchain = pins(args.toolkit, args.workspace)
    atomic_json(output / 'toolchain.json', toolchain)
    image = args.workspace.resolve() / 'binary/master/game_scarlett_master.exe'
    config = {'schema': 1, 'execution_enabled': False, 'image': str(image),
        'input_sha256': json.loads(target.read_text())['input_sha256'],
        'workspace': str(args.workspace.resolve()), 'toolkit': str(args.toolkit.resolve()),
        'registry': str(future / 'work/private/autonomy/registry.json'),
        'registry_sha256': sha256(output / 'registry.json'),
        'toolchain': str(future / 'work/private/autonomy/toolchain.json'),
        'toolchain_sha256': sha256(output / 'toolchain.json'),
        'campaign': str(future / 'work/private/autonomy/campaign'),
        'budgets': {'jobs': 1, 'campaign_seconds': 600, 'ghidra_seconds': 180}}
    atomic_json(output / 'config.json', config)
    print(json.dumps({'prepared': True, 'execution_enabled': False,
                      'files_pinned': len(toolchain['files']), 'download_bytes': 0}))


if __name__ == '__main__':
    main()
