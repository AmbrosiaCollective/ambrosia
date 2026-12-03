# Phase-one persistent whole-module analysis

Status: phase-one qualification complete with explicit incomplete-analysis
dispositions. Sixteen DLL contexts are verified; main import remains CPU-incomplete.
The authorized scope covers phase one only. The older
snapshot-based campaign and its launch holds remain unchanged. Inputs and all
Ghidra databases, exports, fingerprints and raw diagnostics remain private.

## Authored fixture compilation

`tools/build_analysis_fixtures.py` accepts only the four bounded single-link files
under `fixtures/persistent`. It uses installed Clang 18 to emit AMD64 COFF, then
installed GNU ld's `i386pep` backend to link a PE executable and dependency DLL.
It reuses the exact pinned original compiler namespace/filter and unchanged
2 GiB AS, 45/50 CPU seconds, 60-second command wall, 64 MiB scratch and 128-FD
bounds. Eleven checks precede syntax, compile and link commands, including
source hashes, read-only source, hidden home/credentials/game/GPU and network
denial. Validate a writable-source omission before using outputs. Returned PE
artifacts are each capped at 1 MiB; the helper never executes them.

The fixture contains initialized global pointers, virtual dispatch, a cross-DLL
import, compiler-emitted exception cleanup/catch metadata, TLS data/callbacks
and constructor initialization. Its dependency supplies a deliberately inert
exception-personality symbol only to permit linking. This is an analysis fixture,
not a working Windows exception runtime, and no PE fixture executes on the host.

## Separate isolated Ghidra service

The fixed headless service retains the reviewed large-import
profile's privacy, network/process allowlist, exact executable descriptors and
interpreter-cache W^X controls. Preserve historical helpers. Keep 64 GiB AS,
8 GiB data/sampled RSS, 2 GiB heap, 64 tasks, 512 FDs and 256 MiB files initially.
The earlier whole-image attempt hit its 180-second CPU limit, so the separate
profile uses a bounded 900/960-second process CPU budget and at most 1,200
seconds of parent wall for an import. Measure fixture and representative-module
costs; document/qualify any further measured bound changes before use.

A separate `ghidra_whole_large_db_guard.py` is prepared for a measured database
file-limit failure. It changes only the per-file bound to 1 GiB and its matching
assertion; it does not raise the 256 MiB input or 64 MiB inventory-export bounds.
Validate all 41 guards and a writable-request omission on authored inputs first.
Select it only when the smaller profile's measured database footprint requires
it. Resource-profile selection is recorded per pass and does not change program
identity, processor/compiler rules or analysis semantics. Both guard sources
are included in the project/tool fingerprint. State remains under a sampled
32 GiB aggregate storage watchdog with a 16 GiB free-space floor; neither is a
hard filesystem quota. Earlier profiles stay unchanged.

The new parent sampler follows child lists for every thread, not only the group
leader, so a decompiler launched by a Java worker is included. CPU counters are
sampled separately from the outer process's reaped usage; fast-lived processes
and final unsampled ticks may be missed. RSS is still sampled, never a hard cap.

Import and auto-analysis are separate transactions. Keep original file bytes,
memory/data mapping and all available modules in a shared private project with
explicit external-program links. Each mutable pass starts from a verified saved
generation; only a successful, identity-checked result activates its successor.
Interrupted/failed generations remain diagnostic evidence. Reopen without
analysis to verify the saved context independently. Script caches are bound to
the complete source/tool/settings identity and hash-checked saved generation;
source changes refuse reuse, so timestamps cannot silently qualify a stale class.

The fixed script reports Ghidra's timeout flag, actual settings and complete
function/memory inventory coverage separately from analysis completion. A normal
process exit or saved database alone cannot establish successful analysis.
Repeated auto-analysis passes requeue work over retained program state; the
service must not claim to serialize Ghidra's internal task queue.

The exported settings are the actual sorted analysis-option values obtained from
Ghidra for each program, with a SHA-256 identity. Receipts also include every
memory block, retained original-file hash, full function listing, listing counts,
and bounded complete bookmark export. Those counts describe the current database;
they are not a proof of complete semantic coverage. Error bookmarks or analysis /
unclassified ERROR diagnostics prevent a completed-pass disposition. Ghidra's
specific missing-host-CA diagnostic is recorded separately because it immediately
falls back to the pinned JDK trust store and the namespace denies networking.

A shared project keeps programs at its root. Available imported dependency names
are linked explicitly to those saved program paths; reopen verifies target files
exist once every input is imported. Missing platform providers remain unresolved.
Fixture contracts verify original initialized values and pointers, selected
function bodies, typed signatures and bounded decompiler results. Production
analysis has no fixture-specific type guesses or hand-authored success override.

Batching shares JVM startup across a bounded selected module set. Every selected
program must produce its own hash-checked receipt; imports and mutable analysis
must save every selected program. Missing receipts, save failures, changed source /
input identity or nonterminal process results never activate a new generation.
The Java pre-script aborts unselected programs before analysis, without deleting
them. Failed and interrupted generations remain private diagnostic evidence.

The first authored auto-analysis hit the original 32-task hard limit while the
Function ID analyzer created a GSwing worker (`pthread_create` returned EAGAIN).
The separate phase-one draft therefore uses a hard 64-task limit; two analysis
CPUs, heap/address/data/RSS/file/FD/CPU/wall bounds and fixed executable allowlist
remain unchanged. Its earlier 32-task draft and failed generation are retained
privately. This change does not alter historical profiles. Qualify both 41-guard
variants and omission controls again before accepting analysis with this bound.

## Foreground operation

`tools/run_persistent_analysis.py` is an explicit foreground stage; it creates no
scheduler or campaign. Supply the verified toolkit receipt and authored W^X
adapter identity, a private bundle, a private state directory, a fresh attempt
label, and either `--module NAME` or `--batch`. The bundle schema is 1 with purpose
`authored_qualification` or `phase0_inputs`; each module records name, path, bytes,
SHA-256, image base and independent section metadata. Module names are bounded
case-insensitive unique basenames. Inputs are capped at 256 MiB each, 64 modules.

Use `--mode=--self-check` for guard-only checks, then `--mode import`,
`--mode analyze --analysis-seconds SECONDS` and `--mode inspect` in separate
terminal stages. Analysis slices are 1–300 seconds per selected program; the
parent wall is separately bounded at 1,200 seconds. A batch can select an explicit
`--batch-start` / `--batch-count` range; import selects from not-yet-imported
programs. The private `current.json` identifies the active generation and module
dispositions. Its tree includes hashes of the saved database, settings and cache.
Never edit it to bypass an identity failure; qualify a new state after source /
tool changes. Do not overlap Java stages using this toolkit: the executable
read-only probe can fail closed with ETXTBSY while another stage is executing it.

Fixture-only `--expectations` contracts provide per-module function/data/type
checks. `--omission script`, `--omission request` and `--interrupt-probe` are
admitted only for authored input bundles. The interruption probe stops after
analysis inspection but before the final receipt/save, leaving the prior active
checkpoint intact. It does not demonstrate serialization of an in-flight analyzer
queue. A separate one-second analysis test exercises cooperative timeout saving
and a later longer pass reanalyzes that retained partial database.

A successful stage result means its context/receipt/checkpoint checks passed.
Read each module's `analysis_pass_completed`, timeout, error/bookmark and coverage
fields separately. `recovery_complete` always remains false in phase one.
A completed Ghidra pass is not source recovery or a source-build guarantee.

Ghidra's per-file analysis timer is cooperative, not a hard CPU or wall limit.
The pinned headless implementation also calls post-script analysis with a dummy
monitor; any work left there remains bounded by the separate process CPU and
parent wall controls. Preserve timeout flags even if later processing finishes.
A timed-out pass cannot receive a completed-analysis disposition. Reopening and
requeueing analysis use saved program state, not a serialized scheduler queue.


The parent matches successful save receipts to each exact requested program path;
aggregate counts are insufficient when unselected project programs also save.
Required Boolean receipt flags are checked, and the complete result is constructed
before current-state activation. Targeted regressions reproduce both an unrelated
program's save masking a missing save and a missing timeout flag advancing state
before a later error. Neither malformed case advances the final controller.

## Main-import extension

DECOMP-012 adds the separate `--long-import` profile for a measured 900-second
CPU failure with an unfinished 239.9 MB cache. Its fixed guard admits only
self-check/import/inspection, with 3,600/3,660 CPU seconds, at most 5,400 seconds
parent wall and the existing 1 GiB file bound. It preserves the 2 GiB heap,
64 GiB AS, 8 GiB data/sampled RSS, 64 tasks, 512 FDs and all privacy/network /
execution/W+X restrictions. Source/input and export bounds stay unchanged.
Earlier profiles are preserved. Record these resource selections per attempt;
validate guard omissions and authored import/reopen before real use. A fresh
project retains the original qualified project and sealed evidence unchanged.
