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

## Persistent fixture acceptance

Local implementation commit: `caaa43d`. The final authored project imports both
programs, analyzes selected whole modules, applies and retains the independently
specified dispatch signature, reopens read-only and verifies the real saved
provider target. It retains seven engine functions and three support functions;
these are authored fixture counts, not title recovery totals. Global value and
pointer bytes, TLS access, virtual indirect call and cross-module import remain
visible in saved context and selected decompiler outputs.

Three specific negative controls reject missing functions, changed initialized
data and an incorrect expected return type despite Ghidra returning zero. Each
produces the intended script error and leaves the active checkpoint hash intact.
A deliberate SIGKILL between inspection and receipt/save also leaves it intact;
a subsequent analysis and read-only reopen pass. Changed cache content with its
original timestamp and an earlier controller identity are rejected before Java.
The eleven strict-sandbox model tests pass against the final source snapshot.

The fixed executable allowlist denies Ghidra's GNU demangler subprocess. Its
error is preserved, and the controller conservatively labels the batch analysis
incomplete even though required fixture checks and checkpoint transactions pass.
It is not silently discarded or treated as evidence of full analysis. Cooperative
timeout saving/resume also passes: a one-second pass saves nine functions with
both program timeout flags set; a longer pass restores all ten, and read-only
reopen verifies the retained database. The first real-module import is underway.

## Real-module import measurement

The first available native DLL imports and reopens successfully in the shared
project. Import measures 47.473 seconds wall, 48.11 sampled process-tree CPU
seconds and 331,300,864 bytes sampled peak RSS; its largest retained file is
1,933,312 bytes. The normal 256 MiB file profile remains appropriate for the
remaining dependency import attempt. The fixed higher database-file profile
has not been selected for real inputs without a measured need. Remaining native
modules and their analysis/resume dispositions are still pending.

The remaining fifteen DLL imports succeed as one bounded transaction. Together
with the representative DLL, sixteen programs retain 9,639 current loader-known
functions. All fifteen complete original-file receipts, function-list row counts
and exported artifact hashes independently verify. The batch measures 202.735
seconds wall, 205.74 sampled process-tree CPU seconds and 289,755,136 bytes
sampled peak RSS. The main executable import is now running against this saved
checkpoint; whole-project reopen and analysis/resume qualification remain open.

Pinned loader source review confirms that PE runtime-function entries receive
individual function/data annotations. This suggests a costly main-image import
path given its large unwind table, but no sampled stack or per-entry timing is
claimed. The current attempt retains default loader behavior and complete input
mapping; it has not substituted a section snapshot or omitted the table.

## Largest-module incomplete disposition

The main executable does not finish import under this profile. The terminal
service returns 152, consistent with SIGXCPU at its 900-second soft CPU
limit (hard limit 960 seconds); sampled process-tree CPU is 900.37 seconds, wall 897.347 seconds
and sampled peak RSS 819,372,032 bytes. The largest working file is 239,943,680
bytes, below 256 MiB. Raising only the database-file bound would not address this
measured CPU failure, so the 1 GiB variant is not selected for it.

No completed script receipt or saved main program exists. Main reopen/analysis
are therefore unavailable, not successful or silently skipped. Its failed
working generation and all raw diagnostics remain private. The last verified
sixteen-program checkpoint stays active and byte-identified; dependency reopen
and analysis/resume qualification are proceeding. A longer qualified CPU import
or a reviewed loader performance change remains necessary before full main-module
inventory. Phase one's explicit incomplete-analysis allowance must remain visible
in acceptance; no whole-game analysis or recovery is claimed.

## Requested-program save verification

Review found that aggregate save-message counts could be satisfied by saves of
unselected programs. A focused synthetic test reproduces acceptance of a requested
import whose only save receipt names another program. The corrected parent
requires every exact requested program path and rejects explicit save errors;
thirteen strict-sandbox controller tests pass, including same-prefix and duplicate
save controls. The initial stand-in omitted a required timeout field; that failed
probe is retained, then the complete stand-in reproduces the actual baseline bug.

The completed first real analysis batch independently contains a save receipt
for each requested program; no observed checkpoint was accepted without one.
It saves partial analysis with timeout flags. The next stage was deliberately
held by a labelled reservation before launching Java, preserving this checkpoint
while changing the fingerprinted verifier. Fresh fixture and real project state
will qualify the corrected parent; older projects are not silently reused.
The Ghidra script, guards, toolkit and guest command are unchanged. The recorded
main-import CPU failure occurred before the changed post-success verifier and
remains an exact historical incomplete disposition, not a claim of a new run.


A malformed-receipt control also reproduced checkpoint activation before a later
missing timeout-field error. The final parent validates required Boolean flags
and constructs the complete result before activating current state. Fourteen
strict-sandbox tests pass against the exact candidate; the baseline missing-flag
case fails by observing an incorrectly advanced checkpoint. Live Java fixtures
always supplied complete flags; no observed game-input receipt was malformed.
The completed prior fixture workflow remains preserved. A fresh positive live
cycle qualifies the final parent; the unchanged Java-side omission/signature /
interruption paths retain their measured receipts and exact source identities.


Final parent commit `647f3cf` passes a fresh live fixture import, whole-module
analysis, typed analysis and read-only reopen. Its one-second timeout checkpoint
again retains nine functions; longer analysis restores ten and reopens correctly.
Actual changed-cache and old-controller controls reject before Java. The exact
fourteen-test isolated candidate matches the committed parent and test source.
Fresh real dependency import/reopen and two bounded analysis passes per program
are proceeding under this identity. The historical main-failure launch/resource
functions and pre-exit code path are AST-identical to the final parent; only
post-exit receipt/save verification and activation ordering changed.


All sixteen DLLs now have a verified first bounded analysis checkpoint under the
final parent. Their current databases contain 10,369 known functions;
10 program receipts carry timeout flags. The conservative policy
also retains batch-level errors, so these are checkpoint/coverage results,
not full analysis or recovered-source claims. A second pass is running against
the retained programs, followed by independent read-only reopening and audit.
