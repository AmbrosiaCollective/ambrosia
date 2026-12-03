# Ambrosia decompilation

A separate local track for recovering bounded CPU behavior and validating it
against the original code. The native-menu worker continues in its own checkout.

The full project goal is [a recovered-source native engine](GOAL.md): editable,
rebuildable engine source with direct native platform backends, without original
game CPU execution, guest CPU state or a required console compatibility frontend.
The plan covers complete inventory and persistent analysis, source/data recovery,
native startup, the actual interactive game menu, offline gameplay and platform
validation. The requested phase-zero inventory/reference goal is complete.
Phase-one qualification is recorded in [DECOMP-011](reports/DECOMP-011.md); the old autonomous
campaign remains parked.

The earlier initialized-window/resource checkpoint remains the first integration
milestone. Existing native host backends may be reused directly. See
[the startup architecture](docs/native-recovery.md) and
[the dependency pass](reports/DECOMP-004.md). Linux x86-64 and AMD64 PE are the
currently tested host/input pair, not universal coverage.

The first milestone recovers one call-free 32-byte block-swap routine into C++.
Its name is provisional. The original leaf and compiled recovery agree in 25,350
memory comparisons; a deliberately wrong-width control produces mismatches.
See [the milestone report](reports/DECOMP-001.md) for scope and limitations.

A second recovery covers a branching byte-copy helper on a static startup
dependency path. Its native C++ agrees with the original and an independent
memory model in 32,932 cases. It remains private and unintegrated; see
[the startup recovery evidence](reports/DECOMP-004.md).

The recovered thread-initializer dispatcher also agrees with its original in
1,280 controlled state/callback/reentry comparisons. Dependency mapping now
includes reviewed initializer tables and locked atomic instructions; see
[the dispatcher milestone](reports/DECOMP-005.md). These component results do
not establish source-only game startup.

The CRT startup orchestrator now has a canonical private C++ source tree and
native static-library build. Its exact source passes 778 original/model
comparisons with controlled dependencies. Real initializer bodies, native
dependency implementations, structured exceptions and game entry remain open;
see [the CRT core milestone](reports/DECOMP-006.md).

One C initializer's complete four-function chain is now recovered as a native
two-word state update, with 800 original/native comparisons and no dependency
stubs. Both canonical components build together; see
[the closed initializer milestone](reports/DECOMP-007.md). The remaining real
startup dependencies and source-only window are still unfinished.

Tracked tools use the Python standard library and the installed LLVM18 C API.
No dependencies were downloaded. The PE inventory lists unwind-described ranges;
it deliberately does not claim a complete function census or a decompilation
percentage. Unwind-less leaf functions, shared tails and inlined code need
additional analysis.

Run synthetic checks through the enclosing workspace's existing strict launcher:

```sh
python3 -I "$WORKSPACE/scripts/run_isolated.py" \
  --source "$DECOMP" --evidence "$DECOMP/work/private" \
  --label synthetic-check -- /src/tests/test_inventory.py
```

Static inventory uses a read-only input mount and a read-only tool mount. Its
per-function output is private; redirect the launcher's display to `work/` too:

```sh
python3 -I "$WORKSPACE/scripts/run_isolated.py" \
  --source "$INPUT_DIRECTORY" --review "$DECOMP/tools" \
  --evidence "$DECOMP/work/private" --label inventory-check \
  -- /review/inventory.py /src/INPUT.exe "$EXPECTED_SHA256" \
  > "$DECOMP/work/private/inventory-display.log"
```

The private manifest, recovered source and validation harness live under ignored
`work/private/`. They are intentionally excluded from Git. A compiler invocation
for the inspected two-file probe uses:

```sh
python3 -I "$DECOMP/tools/compile_probe.py" \
  --source "$DECOMP/work/private/recovery-source" \
  --output "$DECOMP/work/private/NEW_BUILD_DIRECTORY" \
  --compiler-helper "$WORKSPACE/scripts/build_native_isolated.py"
```

The helper is hash-pinned; changes require a fresh review. No runtime replacement
is installed by this project. Recovered code stays private pending separate
provenance/licensing and integration decisions.

## Autonomous pipeline

The reviewed-case controller and adapters are documented in
[autonomous-pipeline.md](docs/autonomous-pipeline.md). It connects persistent
Ghidra analysis, independent LLVM/Capstone checks, the isolated compiler and the
existing differential harness. Unfamiliar discovered functions remain held.

Construction and execution are separate. The tracked build-only hold and private
execution configuration default to disabled. Readiness requires a complete
synthetic integration pass and the separate fixed Ghidra profile's guards and
omission controls. No timer or background campaign is created.

Startup graph development changes the code fingerprint. The earlier autonomous
readiness receipt does not qualify changed code; a new full qualification is
required before another campaign. Static analysis has its own synthetic checks
and uses the original strict read-only isolation profile.

## Latest local milestone

DECOMP-016 completes the phase-two inventory acceptance gate: seventeen modules,
116 sections, 309,195 selected function records, 878,132 decoded instructions,
963,785 defined data items, and a joined code/data/type/reference evidence graph.
The 47 independently verified bodies remain distinct from unverified records;
310,628 function/range-start candidates still lack independent boundary proof.
Original function/variable totals and unseen runtime edges remain unknown. This
is inventory completion, with phase three still planned. See
[the acceptance report](reports/DECOMP-016.md).

DECOMP-015 extends the startup cohort with fifteen TLS initializer callbacks and
one required dependency: sixteen additional normal-flow bodies and reproducible
C candidates. Static evidence identifies the shared control-flow guard dispatch
mechanism, the finite initializer table and consumer-side TLS/cleanup layouts.
The previous thirty-one bodies remain in the combined context. These candidates
are not rebuilt or behaviorally verified source; full phase two remains open.
See [the callback and storage report](reports/DECOMP-015.md).

DECOMP-014 verifies 31 startup normal-flow bodies in the retained whole-program
context, including entry/TLS roots, with 31 reproducible decompiler C candidates
and caller/data reference evidence. One body and two outgoing calls remain held /
unresolved. These are not rebuilt native source. Phase two remains incomplete;
work stopped for review. See [the focused-body report](reports/DECOMP-014.md).


DECOMP-013 reaches the first phase-two discussion milestone: saved/reopened main
analysis with 407,503 decoded instructions, plus a seventeen-module structural
code/data/prototype census and bounded startup reference graph. Function bodies
and types remain unresolved; full phase two is not complete. Work stopped for
review. See [the milestone report](reports/DECOMP-013.md).


DECOMP-012 successfully imports the complete main executable and verifies its
saved database through read-only reopen. The fresh shared project contains all
17 modules; the main has 298,743 loader-created function records. Auto-analysis
was disabled, and work stopped at the requested verified-import boundary. See
[the import report](reports/DECOMP-012.md).


DECOMP-011 completes phase-one qualification with explicit incomplete-analysis
dispositions. The final parent passes fourteen isolated tests and live fixture
persistence, signatures, negative controls, timeout and interruption recovery.
Sixteen DLLs import, reopen and resume with 10,432 current function records;
analysis remains partial. Main-image import hit its 900-second CPU limit and has
no saved program. This is not recovered game source. Phase two has not started.

DECOMP-010 completes phase zero: 110 existing inputs plus two workspace copies,
17 native AMD64 modules, full physical-file hashes, normal/delay dependency and
symbol dispositions, and a reverified historical startup reference. The reference
owns a shown window and graphics resources but stops before a game frame; exact
file-read attribution and input responsiveness remain unmeasured. See
[the phase-zero acceptance report](reports/DECOMP-010.md). No game code ran during
this phase, and this is not a complete function inventory or new source recovery.

DECOMP-008 qualifies bounded multi-function startup analysis and validates two
closed C++ initializer entries as one native record component. The real batch
decompiles 24 bodies; seven requested bodies remain held for review. All 1,024
original/native record comparisons pass. Live source-only initialization and the
visible-window goal remain open. See [the report](reports/DECOMP-008.md) and
[batch-analysis instructions](docs/startup-batch-analysis.md).
