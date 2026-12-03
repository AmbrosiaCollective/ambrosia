# Phase-one persistent whole-module analysis

Status: under construction. The active goal covers phase one only. The older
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

## Planned isolated Ghidra service

Prepare a separate fixed headless service retaining the reviewed large-import
profile's privacy, network/process allowlist, exact executable descriptors and
interpreter-cache W^X controls. Preserve historical helpers. Keep 64 GiB AS,
8 GiB data/sampled RSS, 2 GiB heap, 32 tasks, 512 FDs and 256 MiB files initially.
The earlier whole-image attempt hit its 180-second CPU limit, so the separate
profile will use a bounded 900/960-second process CPU budget and at most 1,200
seconds of parent wall for an import. Measure fixture and representative-module
costs; document/qualify any further measured bound changes before use.

Import and auto-analysis are separate transactions. Keep original file bytes,
memory/data mapping and all available modules in a shared private project with
explicit external-program links. Each mutable pass starts from a verified saved
generation; only a successful, identity-checked result activates its successor.
Interrupted/failed generations remain diagnostic evidence. Reopen without
analysis to verify the saved context independently. Script caches are bound to
the complete source/tool/settings identity and hash-checked saved generation;
source changes refuse reuse, so timestamps cannot silently qualify a stale class.

The fixed script will report Ghidra's timeout flag, actual settings and complete
function/memory inventory coverage separately from analysis completion. A normal
process exit or saved database alone cannot establish successful analysis.
Repeated auto-analysis passes requeue work over retained program state; the
service must not claim to serialize Ghidra's internal task queue.
