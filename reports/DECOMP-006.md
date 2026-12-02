# Recovered CRT startup core

Based on local 13db7ec. The same native-runtime reference is preserved and other
workers remain untouched. A canonical private source project now contains the
CRT orchestration component with typed native dependencies, separate from its
test fixtures and original-code oracle. It builds a native static library;
it is not yet a linked startup executable or a verified game window.

## Measured initializer workload

Static inspection finds four C-initializer slots with three non-null targets,
and 1,115 C++ slots with 1,114 non-null targets. The first attempt stops before
execution because the original 1,024-pointer analysis bound is insufficient.
The narrowly extended bound is 4,096 pointers/table, at most sixteen tables;
output remains capped at 7 MiB and execution/resource profiles do not change.
An authored 1,115-slot fixture and excessive-extent rejection join the retained
graph suite: all twenty-one cases pass under the original strict sandbox.
These table entries are dependencies, not a complete game-function count.

The original entry routine's 369 bytes decode into 99 instructions. Both
decoders agree on boundaries. Unwind/input identity, exact instructions, all
branch destinations, nineteen dependency identities and nine RIP-relative
operands are checked before entry. Separate exception-path instructions are
preserved as evidence; structured-exception semantics are not yet recovered.

## Source and behavioral evidence

The readable recovery retains runtime initialization, startup-state phases,
constructor ordering/failure, nested-lock release, validated TLS callbacks,
destructor registration, entry arguments, normal cleanup and process exit.
Its native dependency declarations do not load PE modules, invoke original
instructions or use a console ABI. Their real implementations and the initializer
bodies are still needed. The controlled test implementations are not shipped
as a completed runtime.

The oracle leaves the original routine bytes unchanged. Nineteen fixed native
observers replace dependency entrypoints through bounded test-owned trampolines.
Code/stub pages transition from RW to private RX in a transient 32 MiB anonymous
reservation; data stays nonexecuting. Controlled nonreturn services stop through
a native test escape. No actual initializer body or game-entry body executes.
Guest limits remain 512 MiB AS, 40/45 CPU, 8 MiB files and 64 FDs, with the same
eleven hiding/environment/network/process-denial checks and default outer sandbox.

All 778 original/native/independent-model comparisons pass. The corpus covers
state 0/1/2/3, initialization failure, constructor error, nested lock values,
callback presence/validation, narrowed window mode, signed entry results and
managed/unmanaged cleanup. Outcomes are 388 ordinary returns, 384 nonreturning
process exits and six fast failures. Complete ordered service events, state
observed at each event, normalized pointer arguments, final state and result
are compared. A deliberately early terminal-state publication differs in 260
cases. Synthetic comparisons pass before original entry without game input.

The canonical source removes test switches and negative implementations. Its
exact header/body are flattened for the same reviewed two-unit compiler probe;
a test-only mutation is appended outside the canonical source. Fresh synthetic
and original comparisons again pass all 778 cases, with 260 detected controls.
This repeats the corpus for a changed artifact; it is not 1,556 distinct cases.
Final original comparison takes 0.860s with 265,408,512 bytes sampled peak RSS.
Input, source and artifact hashes match afterward; no timeout/watchdog fires.
Only Linux x86-64/GCC is verified. Exception propagation, real dependency
implementations, live-loader integration and source-only startup remain open.

## Native project build

The private CMake source tree contains no original addresses, original ABI
bridge or negative controls. Its separate compiler-only helper accepts a fixed
library-only CMake recipe and pinned manifest. Inputs are bounded to 32 files,
1 MiB each/4 MiB total; output archive is at most 1 MiB. Sixteen guards precede
source-only syntax checks and configure/build. The original compiler namespace,
network filter and 2 GiB AS, 45/50 CPU, 64 MiB files, 128 FDs and 60s/command are
retained. Source is read-only; home/credentials, game inputs and GPU nodes are
hidden. CMake uses static try-compiles, serial build and no runtime/test command.

Guard, syntax, configure and build all pass. The returned native archive is
3,202 bytes and is never executed. Source, manifest, compiler/tool and artifact
hashes pass before/after checks. A writable-source omission fails before syntax;
an incorrect manifest and attempted CMake command are refused before build-output
creation. A malformed C++ control returns nonzero at syntax and prevents
configure/build/artifact return. Original helpers and guest profiles are unchanged.

An initial component build failed on a test event name colliding with a standard
library declaration. No artifact ran. The source/logs are preserved; renaming
the event gives a successful fresh build. All failed array/build attempts remain
separate evidence. No game bytes, recovered source, private manifests, object
code or raw diagnostics enter Git.

Current paginated coordination bodies/heads match DECOMP-005; all comments,
submitted reviews and inline threads remain empty. No overlapping recovery,
public claim, publication or remote mutation. Sources:
[PRs](https://github.com/AmbrosiaCollective/ambrosia/pulls) and
[issues](https://github.com/AmbrosiaCollective/ambrosia/issues).
Existing package/toolkit/reference are reused; no dependency acquisition or
shader work. The next work supplies real native startup dependencies and
recovers initializer/game-entry behavior. The full goal remains active.
