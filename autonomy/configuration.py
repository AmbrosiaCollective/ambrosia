"""Sealed local inputs and explicit execution policy. No environment expansion."""
from pathlib import Path
import os

from autonomy.records import identifier, read_json, regular, require, sha256


def load(path):
    config = read_json(path)
    require(set(config) == {'schema', 'execution_enabled', 'image', 'input_sha256',
                           'workspace', 'toolkit', 'registry', 'registry_sha256',
                           'toolchain', 'toolchain_sha256', 'campaign', 'budgets'},
            'unexpected configuration fields')
    require(config['schema'] == 1 and type(config['execution_enabled']) is bool,
            'unsupported configuration schema')
    budgets = config['budgets']
    require(set(budgets) == {'jobs', 'campaign_seconds', 'ghidra_seconds'}, 'invalid budget fields')
    for name, low, high in (('jobs', 1, 8), ('campaign_seconds', 60, 1800), ('ghidra_seconds', 30, 300)):
        require(type(budgets[name]) is int and low <= budgets[name] <= high, 'budget outside reviewed bounds')
    for name in ('image', 'workspace', 'toolkit', 'registry', 'toolchain', 'campaign'):
        require(isinstance(config[name], str) and Path(config[name]).is_absolute(), 'paths must be absolute')
    require(len(config['input_sha256']) == len(config['registry_sha256']) == len(config['toolchain_sha256']) == 64,
            'invalid fingerprint length')
    require(sha256(regular(config['registry'], 1024**2)) == config['registry_sha256'], 'registry fingerprint mismatch')
    require(sha256(regular(config['toolchain'], 4 * 1024**2)) == config['toolchain_sha256'], 'toolchain fingerprint mismatch')
    campaign = Path(config['campaign'])
    require('work' in campaign.parts and 'private' in campaign.parts, 'campaign must be in private ignored work')
    registry = read_json(config['registry'])
    require(registry.get('schema') == 1 and isinstance(registry.get('cases'), list), 'invalid registry')
    require(len(registry['cases']) <= 32, 'reviewed registry exceeds bounds')
    seen = set()
    for case in registry['cases']:
        identifier(case['id'])
        require(not case['id'].startswith('discovered-'), 'reviewed identifier uses the discovery namespace')
        require(case['id'] not in seen, 'duplicate case identifier')
        seen.add(case['id'])
        require(set(case) == {'id', 'reviewed', 'target', 'target_sha256', 'harness',
                              'harness_sha256', 'source', 'source_sha256'}, 'invalid reviewed case fields')
        require(case['reviewed'] is True, 'unreviewed cases may not be admitted')
        require(set(case['source_sha256']) == {'recovered.cpp', 'abi_bridge.cpp'}, 'unexpected source inputs')
    return config, registry


def verify_tools(config):
    pins = read_json(config['toolchain'], 4 * 1024**2)
    require(pins.get('schema') == 1 and isinstance(pins.get('files'), dict), 'invalid toolchain pins')
    require(1 <= len(pins['files']) <= 25000, 'toolchain pin count outside bounds')
    for name, expected in pins['files'].items():
        path = Path(name)
        require(path.is_absolute() and path.is_file() and sha256(path) == expected, 'toolchain identity changed')
    for name, expected in pins.get('links', {}).items():
        require(Path(name).is_symlink() and os.readlink(name) == expected, 'toolchain symlink changed')
    return config['toolchain_sha256']


def verify_case(case, input_hash):
    target_path = regular(case['target'], 65536)
    harness = regular(case['harness'], 65536)
    require(sha256(target_path) == case['target_sha256'], 'target manifest changed')
    require(sha256(harness) == case['harness_sha256'], 'reviewed harness changed')
    source = Path(case['source'])
    require(set(path.name for path in source.iterdir()) == set(case['source_sha256']), 'source directory changed')
    for name, expected in case['source_sha256'].items():
        require(sha256(regular(source / name, 65536)) == expected, 'reviewed source changed')
    target = read_json(target_path)
    require(target['input_sha256'] == input_hash, 'reviewed case belongs to another executable')
    require(type(target['rva']) is int and 0 <= target['rva'] < 2**32,
            'invalid target RVA')
    require(type(target['size']) is int and 1 <= target['size'] <= 64, 'target exceeds execution domain')
    return target
