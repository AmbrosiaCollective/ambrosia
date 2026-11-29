# Reviewed-case autonomous pipeline

The pipeline is built as a foreground, explicitly launched CLI. It creates no
timer, daemon, notification task or runtime replacement. The distributed hold
record disables launch. The private execution configuration is also disabled.

## Stages

1. Verify the complete pipeline/readiness digest, toolchain pins, input hash,
   reviewed registry, source and harness identities. Acquire one campaign lock.
2. Run the existing bounded PE/unwind inventory inside the strict profile with
   a single read-only input file. Newly found candidates without a reviewed
   execution contract enter the private held queue.
3. Independently compare LLVM and Capstone instruction boundaries/mnemonics
   against the original read-only executable. Check the reviewed instructions,
   full input fingerprint, function range and return boundary. Export at most
   64 verified target bytes and their original virtual address into a private
   snapshot; verify its length and hash again before writing it.
4. Import only that snapshot into a persistent per-case Ghidra project with the
   fixed x86-64 Windows compiler specification and original address. Decompile
   the bounded target, then reuse that project on later passes. Pseudocode,
   references and raw logs stay private. Snapshot references do not establish
   whole-program callers. Original-code tests still read the original EXE.
5. Compile only the reviewed two-file C++ recovery and ABI bridge through the
   existing compiler profile. Ghidra pseudocode is evidence, never automatically
   compiled as trusted code. Check compiler status and source/artifact hashes.
6. Run the reviewed original-versus-recovered harness under the original strict
   profile. Require positive comparisons, zero mismatches, a detected incorrect
   implementation, private RX code and no full-game execution.
7. Atomically save receipts and a redacted count-only summary. A failing stage
   stops the campaign. A resumed incomplete case gets a fresh attempt directory
   and repeats all current gates; old evidence is not overwritten.

The first registry covers the privately reviewed leaf from DECOMP-001. The
controller can process additional reviewed cases with the same fixed adapter
layout. Discovery does not automatically promote unfamiliar memory accesses,
calls, ABI assumptions or generated C into executable tests. Further domains
need explicit implementation/review of their contracts and harness adapter.

## Ghidra-only static-analysis profile

This separate fixed service does not change compiler or guest/test profiles.
It mounts only the installed Ghidra/JDK trees and one reviewed export script
read-only, one input file read-only, private persistent state and private output.
Home, credentials, unrelated projects, display and GPU devices are absent.
The environment is cleared; sockets, networking, ptrace, mount/namespace changes,
kernel-control and shared-memory creation are denied by seccomp.

Landlock plus immutable inherited executable descriptors restrict process
execution to the bundled Java executable, its `jspawnhelper`, and Ghidra's
native decompiler. The ELF loader is allowed only as their kernel interpreter;
path-based exec is denied. `execveat` accepts only three protected descriptors
and a fixed, read-only empty pathname page. Those descriptors cannot be closed,
overwritten or marked close-on-exec. Self-memory writes and userfaultfd are
denied, preserving the empty page. `/usr/bin/true` must fail before Java starts.
No shell, arbitrary Java class or CPU guest payload is a supported service
argument. A fixed authored launch probe is available for qualification only.
Java runs interpreted (`-Xint`) with attach and
performance services disabled. W+X requests, anonymous executable maps and
transitions to executable protection outside one fixed 16 MiB interpreter-cache
window are denied. Native file-backed RX library loading remains available.
The inspected native adapter reserves that window for an 8 MiB main cache and
bounded auxiliary startup-stub allocations and converts HotSpot's code requests
into RW mappings. A narrow protection-fault handler changes one
cache page at a time between RW and RX. Simultaneous WX remains denied by the
kernel filter, including inside this window. The export script checks the JVM's
mapping permissions before and after decompilation. No existing guest/test
profile or recovered-code mapping rule changes.

Bounds: two Java-visible CPUs, 32 tasks via RLIMIT_NPROC, 64 GiB address space,
8 GiB data, 2 GiB Java heap, 8 MiB stack, no locked memory or core dumps,
512 FDs, 64 MiB individual files and 180/190 CPU seconds per process. A measured
128-FD JVM startup failure required this separate service's bounded increase;
the compiler and original strict profiles retain their original descriptor caps.
Only unnamed AF_UNIX stream socketpairs are added for the JVM's internal NIO
pre-close mechanism. Socket creation, address binding/connection and all network
pairs remain denied; existing guest profiles retain full socketpair denial.
The parent
uses a 30..300-second stage wall and sampled 8 GiB process-tree RSS watchdog.
RSS is not a hard cap; watchdog observations can overshoot. The controller
limits campaigns to eight reviewed jobs and 30 minutes of foreground wall time.

DECOMP-003 adds the separate `ghidra_large_guard.py` after the first real
executable import failed at the 64 MiB individual-file limit. The controller now
uses this validated 256 MiB file profile; the parent admits the same bound for
this service only. Its 32 checks and every other limit are identical. The
original 64 MiB guard remains unchanged and available. Compiler/guest file caps
and the 16 MiB sampled stdout/stderr watchdog are unchanged.

The full-image retry then hit the original CPU budget during import. Rather
than expanding CPU limits, the normal reviewed-target path now supplies the
verified at-most-64-byte snapshot to Ghidra. Its address and bytes come from
independent checks of the original executable, preserving provenance while
avoiding whole-image import work for this bounded domain. All snapshots are
game-derived private data and remain excluded from Git.

The guard checks hiding, immutable mounts, environment, namespace, resource
limits, network denial, execute allowlisting, WX denial, dropped capabilities
and private output before Java. A writable-script omission must fail before API
code. All 32 guard checks precede Java; the export checks no WX mappings before
and after decompilation. If Landlock or namespace isolation is unavailable, the service fails
closed. Guest/test/code execution is never elevated.

## Launch gates and commands

`config/BUILD-ONLY.json` must be changed to allow launch only after the completed
pipeline is ready to start. The private execution configuration must likewise
have `execution_enabled: true`. `run` also requires the explicit `--execute`
argument and a current readiness receipt from the integration checks.

```sh
python3 -I autodecomp.py status --config work/private/autonomy/config.json
python3 -I autodecomp.py prepare --config work/private/autonomy/config.json
python3 -I autodecomp.py run --config work/private/autonomy/config.json \
  --ready work/private/autonomy/ready.json --execute
```

No `run` command is issued during the construction hold. After all implementation
files exist, validation may use harmless synthetic inputs and mocked adapters.
Such tests establish pipeline/profile wiring and cannot establish retail Ghidra
analysis, new recovered functions, menu progress or whole-program equivalence.
