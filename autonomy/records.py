"""Strict private records, content fingerprints and durable state transitions."""
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile


class Refused(RuntimeError):
    pass


def require(condition, reason):
    if not condition:
        raise Refused(reason)


def sha256(path):
    hasher = hashlib.sha256()
    with Path(path).open('rb') as stream:
        while block := stream.read(1024 * 1024):
            hasher.update(block)
    return hasher.hexdigest()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result


def read_json(path, limit=2 * 1024 * 1024):
    path = Path(path)
    require(not path.is_symlink() and path.is_file(), 'record must be a regular file')
    require(path.stat().st_size <= limit, 'record exceeds its size bound')
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_object)


def atomic_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    require(not path.is_symlink(), 'refusing a symlink output')
    descriptor, temporary = tempfile.mkstemp(prefix='.record-', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8', newline='\n') as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def regular(path, maximum):
    path = Path(path)
    require(not path.is_symlink() and path.is_file(), 'input must be a regular file')
    information = path.stat()
    require(information.st_nlink == 1 and 0 < information.st_size <= maximum,
            'input must be bounded and single-link')
    return path.resolve(strict=True)


def identifier(value):
    require(isinstance(value, str) and re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', value),
            'invalid job identifier')
    return value


def public_summary(jobs):
    counts = {}
    for job in jobs:
        state = job['state']
        counts[state] = counts.get(state, 0) + 1
    return {'jobs': len(jobs), 'states': counts,
            'automatic_runtime_installation': False, 'publication_performed': False}


STEPS = ('queued', 'checked', 'decompiled', 'compiled', 'validated')


def transition(job, expected, following, receipt):
    require(job['state'] == expected, 'unexpected state transition')
    require(STEPS.index(following) == STEPS.index(expected) + 1, 'stage skipping is forbidden')
    require(receipt.get('returncode') == 0 and receipt.get('timed_out') is False
            and receipt.get('stop_reason') is None,
            'failed or unfinished stage cannot advance')
    job['state'] = following
    job.setdefault('receipts', {})[following] = receipt


def code_digest(root):
    paths = []
    for pattern in ('autodecomp.py', 'autonomy/*.py', 'autonomy/*.cpp', 'ghidra_scripts/*.java',
                    'tools/*.py', 'tests/*.py'):
        paths.extend(Path(root).glob(pattern))
    rows = [(str(path.relative_to(root)), sha256(path)) for path in sorted(set(paths))]
    return hashlib.sha256(json.dumps(rows, separators=(',', ':')).encode()).hexdigest()
