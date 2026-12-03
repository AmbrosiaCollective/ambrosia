# Persistent whole-program analysis foundation

Status: in progress on `decomp`. The user activated phase one of
[GOAL.md](../GOAL.md) using the completed phase-zero input/dependency inventory.
The scope ends before phase two. Historical small-snapshot analysis and native
runtime workers remain untouched.

First work: qualify an authored PE64/C++ executable and dependency DLL using
installed Clang/GNU ld, then prepare a separate persistent Ghidra service with
explicit import, analysis, reopen and interrupted-pass receipts. See
[the design and resource bounds](../docs/persistent-analysis.md).

No fixture, recovered CPU code or game executable is run. No new dependencies,
remote mutation, publication or old autonomous campaign launch is authorized by
this task's implementation choices.

## Authored fixture foundation

Installed Clang 18 and GNU ld's PE backend build the executable and dependency
DLL without SDK downloads. The separate compiler-only helper retains original
compiler isolation/resources; all eleven guards and syntax/compile/link stages
pass. A writable-source omission fails before compilation, returning no artifact.
Independent strict-sandbox PE/LLVM inspection verifies initialized global data
and pointer identity, the DLL import, an indirect virtual call, TLS callback,
dynamic constructor and compiler-emitted exception-handler/cleanup metadata.
The linked personality symbol is deliberately inert; no executable runs and no
Windows exception-runtime behavior is claimed.

The separate whole-module service passes all 41 guards. Writable-script and
writable-request omissions stop before Java. Eleven synthetic controller/model
checks pass, including content changes despite preserved timestamps and refusal
to activate a generation after zero exit without a script receipt. These are
foundation checks, not completed Ghidra or game analysis. Fixture persistence
qualification is now underway.

## Qualification findings in progress

The shared project imports both authored modules with retained original bytes,
section mapping and initialized data. An initial inspection exposed external
paths pointing to a nonexistent folder; the fixed script now links providers at
the actual project root. Fresh projects are used after each source change; the
controller rejects earlier script/cache identities before Java.

An authored analysis hit the inherited 32-task hard limit when Function ID
started a GSwing worker. Its failed generation and terminal diagnostics are
preserved; the active imported checkpoint stayed intact. A separate phase-one
64-task bound is now being qualified, retaining two analysis CPUs, 64 GiB AS,
8 GiB data/sampled RSS, 2 GiB heap, 512 FDs, 256 MiB files, 900/960 CPU and
1,200-second maximum wall. No historical profile changes. Both 41-guard variants
and writable-script/request omissions pass with the revised bound.

The normal two-module import measured 42.633 seconds wall, 43.25 sampled
process-tree CPU seconds and about 297 MiB sampled peak RSS on Linux x86-64.
The outer wrapper's reaped CPU statistic does not include detached descendants;
the new sampler traverses every thread's child list. Sampling can miss brief
processes and final ticks, and RSS is not a hard cap. Each pass records limits
and measurements privately.

The script exports actual sorted settings with hashes, complete bounded function
and bookmark listings, memory blocks, retained original-file identities, and
current listing counts. These are database coverage measurements, not complete
semantic recovery. Known offline host-CA fallback diagnostics are retained
separately; analysis/unclassified errors and Error bookmarks prevent a completed
analysis-pass disposition. No real-module use is qualified yet.
