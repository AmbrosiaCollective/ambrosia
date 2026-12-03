#!/usr/bin/python3
"""Run only the reviewed read-only phase-zero inventory with an extended hash-read budget.

Use only in the default outer CLI sandbox, never with elevated tool permissions.
"""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source', type=Path, required=True)
    ap.add_argument('--review', type=Path)
    ap.add_argument('--evidence', type=Path, required=True)
    ap.add_argument('--label', required=True)
    ap.add_argument('--timeout', type=int, default=3600)
    ap.add_argument('entry', nargs=argparse.REMAINDER)
    a = ap.parse_args()
    if not a.label.replace('-', '').replace('_', '').isalnum():
        ap.error('label must be an alphanumeric filename')
    if not 1 <= a.timeout <= 3600:
        ap.error('timeout must be 1..3600 seconds')
    if a.entry and a.entry[0] == '--':
        a.entry.pop(0)
    if not a.entry:
        ap.error('entrypoint is required')
    if a.entry[:2] != ['/review/phase0_inventory.py', 'scan']:
        ap.error('only the fixed data-only inventory entry is allowed')
    source = a.source.resolve(strict=True)
    evidence = a.evidence.resolve()
    evidence.mkdir(parents=True, exist_ok=True)
    for suffix in ('.stdout.log', '.stderr.log', '.run.json'):
        if (evidence / (a.label + suffix)).exists():
            ap.error('refusing to overwrite existing evidence; choose a fresh label')
    bootstrap = Path(__file__).with_name('isolation_input_inventory_bootstrap.py').resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='ambrosia-input-inventory-', dir='/tmp') as td:
        work = Path(td)
        (work / 'home').mkdir()
        (work / 'tmp').mkdir()
        cmd = ['/usr/bin/bwrap', '--unshare-user', '--unshare-pid', '--unshare-ipc', '--unshare-uts',
               '--die-with-parent', '--new-session', '--cap-drop', 'ALL',
               '--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib', '--ro-bind', '/lib64', '/lib64',
               '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp',
               '--ro-bind', str(source), '/src', '--bind', str(work), '/work',
               '--ro-bind', str(bootstrap), '/bootstrap.py', '--clearenv']
        if a.review:
            cmd += ['--ro-bind', str(a.review.resolve(strict=True)), '/review']
        for k, v in {'PATH': '/usr/bin', 'HOME': '/work/home', 'TMPDIR': '/work/tmp', 'LANG': 'C.UTF-8',
                     'LC_ALL': 'C.UTF-8', 'PYTHONHASHSEED': '0'}.items():
            cmd += ['--setenv', k, v]
        cmd += ['--chdir', '/src', '--', '/usr/bin/python3', '-I', '-S', '-B', '/bootstrap.py', *a.entry]
        t0 = time.monotonic()
        timed_out = False
        with ((evidence / (a.label + '.stdout.log')).open('wb') as stdout,
              (evidence / (a.label + '.stderr.log')).open('wb') as stderr):
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                    env={'PATH': '/usr/bin'}, close_fds=True, start_new_session=True)
            try:
                code = proc.wait(timeout=a.timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                os.killpg(proc.pid, signal.SIGKILL)
                code = proc.wait()
        workspace = Path(__file__).resolve().parents[3]
        source_name = str(source.relative_to(workspace)) if source.is_relative_to(workspace) else 'external-source'
        doc = {'label': a.label, 'source_snapshot': source_name, 'entry': a.entry, 'returncode': code,
               'timed_out': timed_out, 'wall_seconds': round(time.monotonic() - t0, 3),
               'limits': {'memory_mib': 512, 'cpu_seconds_soft': 600, 'cpu_seconds_hard': 660,
                          'single_file_mib': 8, 'open_files': 64, 'wall_seconds': a.timeout},
               'isolation': 'bubblewrap user/PID/IPC/UTS namespaces + read-only sources + empty HOME/environment + seccomp network/exec/process-creation denial; outer tool sandbox retained'}
        (evidence / (a.label + '.run.json')).write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8', newline='\n')
        print(json.dumps(doc, indent=2))
        for stream in ('stdout', 'stderr'):
            p = evidence / (a.label + '.' + stream + '.log')
            text = p.read_text(encoding='utf-8', errors='replace')
            print(stream.upper() + '\n' + (text if len(text) <= 20000 else text[:20000] + '\n[display truncated; log retained]'))
        return code if code >= 0 else 128 - code


if __name__ == '__main__':
    raise SystemExit(main())
