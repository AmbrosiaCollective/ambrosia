"""Bounded fixed-command execution, exclusive state and private log capture."""
from contextlib import contextmanager
import fcntl
from functools import partial
import os
from pathlib import Path
import resource
import signal
import subprocess
import time

from autonomy.records import atomic_json, require, Refused


@contextmanager
def exclusive(path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Refused('another controller owns this campaign') from error
        yield
    finally:
        os.close(descriptor)


def tree_usage(pid):
    pending = [pid]
    seen = set()
    resident = 0
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        require(len(seen) <= 64, 'process-tree task bound exceeded')
        try:
            status = Path('/proc', str(current), 'status').read_text()
            children = Path('/proc', str(current), 'task', str(current), 'children').read_text()
        except (FileNotFoundError, ProcessLookupError):
            continue
        for line in status.splitlines():
            if line.startswith('VmRSS:'):
                resident += int(line.split()[1]) * 1024
        pending.extend(int(value) for value in children.split())
    return resident, len(seen)


def child_limits(file_descriptors=128, single_file=64 * 1024**2):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (file_descriptors, file_descriptors))
    resource.setrlimit(resource.RLIMIT_FSIZE, (single_file, single_file))


def run(command, directory, label, wall, deadline=None, rss_limit=8 * 1024**3, fd_limit=128,
        file_limit=64 * 1024**2):
    require(fd_limit in (128, 512), 'unsupported descriptor budget')
    require(file_limit in (64 * 1024**2, 256 * 1024**2), 'unsupported file budget')
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    stdout_path = directory / (label + '.stdout.log')
    stderr_path = directory / (label + '.stderr.log')
    require(not stdout_path.exists() and not stderr_path.exists(), 'logs must not be overwritten')
    require(command and all(isinstance(part, str) and '\0' not in part for part in command),
            'invalid fixed command')
    start = time.monotonic()
    end = min(start + wall, deadline) if deadline is not None else start + wall
    require(end > start, 'campaign wall budget exhausted')
    reason = None
    peak = 0
    with stdout_path.open('xb') as stdout, stderr_path.open('xb') as stderr:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
            env={'PATH': '/usr/bin', 'LANG': 'C.UTF-8'}, close_fds=True,
            start_new_session=True, preexec_fn=partial(child_limits, fd_limit, file_limit))
        try:
            while process.poll() is None:
                resident, tasks = tree_usage(process.pid)
                peak = max(peak, resident)
                if time.monotonic() >= end:
                    reason = 'wall_limit'
                elif resident > rss_limit:
                    reason = 'sampled_rss_limit'
                elif stdout_path.stat().st_size + stderr_path.stat().st_size > 16 * 1024 * 1024:
                    reason = 'output_limit'
                elif tasks > 40:
                    reason = 'task_watchdog'
                if reason:
                    os.killpg(process.pid, signal.SIGKILL)
                    break
                time.sleep(0.05)
            returncode = process.wait()
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
    receipt = {'returncode': returncode, 'timed_out': reason == 'wall_limit',
            'stop_reason': reason, 'peak_sampled_rss': peak,
            'wall_seconds': round(time.monotonic() - start, 3),
            'stdout': stdout_path.name, 'stderr': stderr_path.name, 'command': command}
    atomic_json(directory / (label + '.run.json'), receipt)
    return receipt


def last_json(path):
    import json
    lines = Path(path).read_text(encoding='utf-8').splitlines()
    require(bool(lines), 'stage did not emit a result')
    return json.loads(lines[-1])
