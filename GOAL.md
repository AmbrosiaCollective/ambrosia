# Full recovered-source native engine

Goal ID: DECOMP-009. Planned on 2026-12-02. The user activated a goal limited to
phase 0, completed in [DECOMP-010](reports/DECOMP-010.md), then activated phase 1
in [DECOMP-011](reports/DECOMP-011.md). Subsequent explicit continuations authorized
bounded phase-two milestones. On 2026-12-03 the user activated a goal to complete
phase two. Its inventory acceptance gate is now verified in
[DECOMP-016](reports/DECOMP-016.md); later phases remain planned. No timer or old
autonomous campaign is armed, and historical campaign holds remain in place.

## Objective

Recover the required proprietary engine and library behavior from the available
local binaries into readable, editable, rebuildable source. Build our own native
executables whose engine deliberately owns its data, memory, threading and
platform interactions. Complete source-only startup, the actual interactive game
menu and the supported offline gameplay feature set, then validate each supported
host platform. The original executable and proprietary CPU libraries may be
development references, never executable dependencies of the delivered engine.

This expands the earlier startup-only scope in [native-recovery.md](docs/native-recovery.md).
Its initialized-window checkpoint remains the first integration milestone, not
the end of the project. Existing reports and evidence retain their original scope.

## Architecture and completion contract

- Canonical engine source is ordinary portable C++ with typed calls, explicit
  ownership and native data structures. Original identifiers are useful when
  available but are not required; independently justified types and behavior are.
- Replace platform-dependent calls in recovered source with narrow engine-owned
  interfaces for memory, tasks, files, clocks, input, audio, windows and graphics.
  Backends implement these interfaces using each host's native facilities.
  Recover semantics first; redesign representations through reviewed changes
  with behavioral evidence rather than silently retaining accidental ABI layouts.
- The final engine has no required guest register file, guest CPU dispatcher,
  runtime instruction translator, original-code fallback, PE-based execution of
  proprietary game code or permanent Windows/console API compatibility frontend.
  Transient analysis/lifting and original-versus-native test bridges are separate
  development tools. Trusted sandbox transport is allowed inside native backends;
  its wire contract must express engine operations rather than console ABI calls.
- Rebuild suitable third-party libraries from appropriately licensed source or
  use native compiler/system libraries. Recover required unavailable proprietary
  library behavior. Account for every dependency; do not decompile an operating
  system merely to preserve its old interface. Provenance and license review
  precede adoption, and source access does not authorize redistribution.
- Serialized assets, bytecode and CPU/GPU shared data retain explicit widths,
  endianness and conversion rules. A legitimate engine script VM is allowed;
  it is different from emulating the original CPU. Recover missing VM behavior
  and validate script compatibility. Original game data can remain required.
- Shader conversion, native GPU work and asset handling are distinct workstreams
  with explicit contracts. CPU recovery alone cannot establish rendering or game
  completion. Offline shader translation does not violate this CPU architecture.
- Completion requires a reproducible native source build, direct native backends,
  an audit of build inputs/link dependencies/runtime mappings, and integrated
  behavioral evidence. A pseudocode dump, compiling archive, synthetic window,
  skipped initializer or generated-C lifter does not satisfy the full goal.

## Starting evidence and gaps

Planning baseline: decomp branch `b8e890d66688c1e5a3355b180db5f7cbdd1e4ad5`.
The sibling native-menu head observed for planning is
`8532f38b86d745537bca47e24d8e9312977ee748`; observation is not a qualified
reference run. Freeze a separately verified reference before integration work.
Do not edit either sibling worker's checkout.

- DECOMP-001 through DECOMP-008 contain ten original function entries represented
  by tested recovered behavior, including controlled-dependency probes. They
  are not ten fully integrated engine functions. The current canonical private
  library has three translation units and a 6,270-byte archive, not an application.
- The inventory recorded 299,257 unwind-described ranges, not a complete semantic
  function total. The latest bounded static batch decompiled 24 bodies and held
  seven. Whole-module inventory, data recovery and source-build closure remain open.
- Whole-image Ghidra import previously hit file and CPU limits. The custom toolkit
  convenience exporter also caps output at 10,000 functions and deletes its project.
  Those limitations must be replaced with measured persistent analysis, not
  accepted as a reason to lose caller/data context indefinitely.
- Only Linux x86-64 recovery and component checks are verified. No source-only
  integrated window, interactive game menu or full-game native build is established.

Preserve the recovered components and comparison harness. Requalify changed tools;
old readiness receipts do not qualify new code or automatically release launch holds.

## Work sequence and acceptance gates

Each phase produces a reviewable report, private evidence manifest and explicit
remaining-work ledger. Gate dependent execution on successful preceding checks.
Independent documentation/static work may continue without pretending a failed
integration gate passed. Keep implementation changes in focused local commits.

### 0. Freeze inputs, reference and measurement rules

Status: complete. The designated 110-file input tree and two workspace copies
are inventoried, all 17 native modules have metadata/dependency dispositions,
missing providers/symbols are listed, and the historical reference and its
measurement limits are frozen. See [the acceptance report](reports/DECOMP-010.md).
This is neither a complete function census nor newly executed game startup.

Inventory all available intended EXE/DLL modules, relevant bytecode/scripts,
data packages, legitimate symbols and library sources. Record hashes, sizes,
formats, architectures, module ownership and missing inputs without running them.
Inspect normal/delay imports, exports, relocations, entry/TLS/constructor roots,
exception metadata and dynamically selected dependencies. Separate native,
managed and data-only artifacts. Never assume a dependency is available because
an import names it.

Freeze the native-runtime reference revision and a repeatable startup scenario.
Record initialization order, thread and resource ownership, files accessed,
window/input behavior, graphics objects and precise stopping condition. Treat
the reported black window as a hypothesis until the reference state is measured.
Redact identity-bearing metadata from tracked records.

Acceptance: every available input has a disposition, missing required inputs are
listed, and the reference contract distinguishes pre-frame startup, rendered menu
and gameplay. No unmeasured claim that a black window means one call before a frame.

### 1. Qualify persistent whole-program analysis

Status: qualification gate complete under the explicit incomplete-analysis
allowance below. Sixteen DLLs import, reopen and resume with verified retained
context. The main-image import later succeeds in
[DECOMP-012](reports/DECOMP-012.md), superseding its earlier CPU-incomplete attempt.
Auto-analysis remains partial and no complete recovery is claimed. See
[the acceptance report](reports/DECOMP-011.md) and
[the persistent-analysis design](docs/persistent-analysis.md). The earlier active
phase-one goal ended at this gate; phase two proceeds through later user requests.

Review and prepare a separate isolated Ghidra headless profile with persistent
projects, read-only inputs, resumable analysis and bounded output. Preserve older
profiles. Measure one representative import before choosing justified file, CPU,
memory and wall budgets; verify timeout/failure handling and fail-closed guards.
Retain complete program mapping, data and cross-module context. Save checkpoints
and tool/version/settings fingerprints. Do not use the convenience exporter as
the whole-program pipeline.

Qualify with authored PE64/C++ fixtures containing global pointer initializers,
virtual calls, indirect control flow, TLS, cleanup and exception paths. Include
negative controls for omitted functions, data, incorrect signatures and stale
cache reuse. A process exit of zero is insufficient: require coverage/error
receipts and verified output identities.

Acceptance: persistent import/reopen/resume succeeds on fixtures and then each
available required module, or precisely reports incomplete analysis. An interrupted
run preserves useful state and never reports complete recovery.

### 2. Produce the comprehensive code, data and type inventory

Status: inventory acceptance gate complete on 2026-12-03. See
[DECOMP-016](reports/DECOMP-016.md) for the seventeen-module/116-section region
accounting, retained database/type/reference exports, scoped evidence graph,
negative controls and acceptance audit. All 47 independently verified bodies
persist. Candidate records, unproved boundaries, unresolved edges and remaining
analysis are separately counted; original function/variable totals are unknown.

Earlier checkpoints remain in [DECOMP-013](reports/DECOMP-013.md),
[DECOMP-014](reports/DECOMP-014.md) and [DECOMP-015](reports/DECOMP-015.md).
The explicit completion goal superseded their discussion stops and ends at this
verified inventory gate. Full source semantics/types and native integration remain
open work in later phases. Phase three is planned and has not started.

Use unwind metadata, direct call/tail targets, exports, relocations, callbacks,
vtable candidates and indirect/jump-table analysis. Resolve chained/cold ranges
and overlapping candidates where evidence supports it. Cross-check uncertain
decoding with independent LLVM/Capstone paths. Use strings, constants and data
references to identify subsystem boundaries. Apply legitimate local symbols,
public declarations, Function ID/BSim matches and source-library fingerprints.
Verify matches before substituting behavior.

Build an evidence graph of module/function/data/type/call relationships, shared
state and initialization/cleanup dependencies. Recover signatures from callers
and callees, structure layouts, vtables, field accesses, aliases, ownership,
atomics and exception edges. Verify console overrides independently of PC headers.
Track unknown and conflicting interpretations rather than forcing plausible C.

Acceptance: all available executable regions and relevant data regions have an
accounted disposition; discovered candidates, proven boundaries, unresolved edges
and remaining analysis are separately counted. Original source variable totals
and names are not invented from decompiler temporaries.

### 3. Generate a complete native source-build scaffold

Export bodies, shared prototypes/types, actual initialized globals/constants,
zero-fill storage and pointer/table fixups. Ghidra's referenced global declarations
alone are insufficient. Preserve object identity and aliases without making the
original image mapping a permanent engine dependency. Partition compilation units
by coherent subsystem; keep raw output separate from reviewed source.

Prepare private canonical CMake sources, native entry points, dependency recipes,
compiler diagnostics and an unresolved-symbol/behavior ledger. Mechanically fix
decompiler syntax before semantic rewriting. Define integer, vector, alignment,
aliasing, floating-point and atomic semantics explicitly where compilation could
change behavior. Keep original ABI bridges in tests, outside canonical engine code.

Run a controlled Ghidra-versus-rev.ng comparison on the authored PE64/C++ corpus
if the additional tool is justified and reviewed. Evaluate compile/link success,
initialized data, behavior, readability, CPU-state dependence, resource use and
manual work. Adopt useful passes; documentation or an ELF hello-world result is
not evidence of game support. Do not replace one unqualified pipeline with another.

Acceptance: fixtures rebuild and compare correctly, generated omissions fail
visibly, and at least one connected real dependency set builds from canonical
source with native library replacements. An unresolved required operation fails
explicitly; successful empty stubs are forbidden.

### 4. Recover the complete startup closure and native backends

Work by connected dependency sets: initialization/cleanup, memory and allocation,
thread/task scheduling, files/streaming, timing, input/window, audio and graphics
bootstrap. Reuse reviewed original components and appropriate native backend
implementations through their engine-owned contracts. Preserve historical runtime
source as reference; do not embed its console import facade into the final engine.

Preserve observable behavior before changing ownership or layout. Then make
deliberate changes such as native pointers, explicit allocators, task interfaces
and GPU resource ownership with separate tests. Keep serialization and CPU/GPU
shared layouts distinct from host-private representations. Compare errors,
cleanup, ordering, races and allocation/resource lifetimes, not just return values.

Acceptance: the source-built application reaches the frozen reference's verified
initialized visible-window/resource state with no original proprietary CPU code
executed and no compatibility frontend supplying missing startup behavior.
Audit runtime mappings and source/link provenance. Run a meaningful omission
control that would detect skipped initialization. This is the first integration
milestone, not completion of the menu or game.

### 5. Reach the actual interactive game menu

Recover and integrate the required rendering, shader/resource, UI, audio and
input paths. Validate actual resource contents, pipeline bindings, synchronization
and presentation against measured reference behavior. Reuse archived public
graphics work only after provenance, license, code review and target qualification.

Acceptance: the recovered engine renders the real menu, responds to input,
changes relevant settings, enters/exits the expected states and shuts down cleanly
in repeatable runs. Evidence identifies build/platform/scene, missing features
and resource usage. A launcher menu or a hand-drawn substitute does not count.

### 6. Recover the supported offline game feature set

Extend the same process through world loading/streaming, script execution,
simulation, physics, animation, vehicles, audio, UI and save/load. Include every
required proprietary CPU module in the dependency graph. Account for source-built
library replacements and intentional host substitutions. Avoid spending recovery
effort on unreachable/dead code without evidence it is needed; retain its recorded
disposition and revisit when new execution or static references establish reachability.

Acceptance: a versioned scenario matrix covers the supported offline title's
startup, menu, progression, movement/driving, streaming transitions, interactions,
audio and save/load with recorded outcomes. Every required reachable dependency
is recovered or explicitly replaced and validated. No required unknown is hidden
behind a success stub. Repeat/stress/error cases exercise ownership and cleanup.
An available-input limitation is reported as incomplete coverage, not removed
from scope silently. Online game services remain excluded by workspace policy.

### 7. Prove portability, deliberate control and reproducible delivery

Keep the same engine core and implemented host backends. First verify Linux
x86-64; then qualify Windows x86-64 and macOS ARM64. Add Linux ARM64 and other
systems through measured demand and available test resources. Each platform needs
an actual build and runtime evidence; cross-compilation alone is build coverage.
Unavailable hardware remains an explicit verification gap.

Acceptance: clean builds from pinned source/dependencies, one-command build and
one-command launch per verified host, actionable failures and reproducible resource
reports. Provide an optional polished interactive launcher, distinct from the
game-menu milestone. Run source/build/link/runtime audits proving no original
game-code loading or required guest CPU/console execution boundary. Demonstrate
one deliberate memory/ownership or scheduling change in canonical source and
validate its intended effect without modifying the original binary. Profile real
CPU/GPU workloads before optimizing; no promised FPS gain follows from decompilation.

Full goal completion requires all applicable gates, documented intentional
differences and the supported platform/feature matrix. Finite comparisons provide
scoped evidence, not proof of all-input equivalence or restoration of lost source.

## Tools and resources: account for all, select by evidence

Audit the entire local toolkit and record each capability's disposition. Use
tools when they answer a concrete recovery question, not to increase tool counts.
Verify pinned identities and executable/import/subprocess paths before use.

| Resource | Assigned use / selection rule |
| --- | --- |
| Ghidra 12.2 + JDK | Persistent module analysis; decompiler, types, references, graphs, Function ID/BSim and scripted coverage/source/data export. |
| Capstone, LLVM 18 disassembly | Independent instruction/boundary/flow checks; disagreement holds the affected case. |
| LIEF, pefile, pyelftools | PE/module metadata and input inventory; native ELF artifact/dependency inspection; other formats when present. |
| Triage, strings, hex-view | Input identity/format, strings/constants, exact data/layout investigations. |
| YARA, capa, FLOSS | Targeted library/capability/string evidence when justified; signatures are hypotheses. FLOSS emulation requires reviewed isolation. |
| archive-inspect, 7-Zip | Read-only package/member inventories and bounded needed extraction, without setup execution or duplicate package copies. |
| ILSpy, JADX | Managed .NET or JVM/DEX modules only when inventory establishes those formats; no relevance assumed for native PE. |
| ioc-extract, oletools, pdf-tools | Optional document/metadata inspection if such inputs matter; no DNS/contact, target upload or routine document execution. Otherwise record not applicable. |
| GCC, Clang 18, CMake, GDB | Native source builds, compiler diagnostics, independently compiled checks, isolated debugging and focused sanitizers where qualified. |
| Existing harness and original components | Differential component and connected-path evidence, meaningful mutations, model/oracle comparisons and regression checks. |
| rev.ng / other additional tools | Review/pin and qualify only to close a measured gap. RetDec is optional; reccmp's current 32-bit scope does not qualify it for this AMD64 input. Commercial tools require availability; none is presumed. |
| Public SDK declarations, local legitimate symbols, library source | Recover ABI/types and identify substitutable source dependencies. Match revisions and validate actual console-specific behavior. |
| Archived peers and prior reports | Function discovery, memory/resource, graphics/shader and comparison techniques; inspect licenses and source before reuse. AOT performance is not proof of recovered engine source. |
| Public primary research/docs via CLI | Resolve specific knowledge gaps, cache pinned evidence and distinguish reported results from reproduced results. No proprietary inputs go to remote services. |

Relevant prior research:
[rebuildable-decompilation study](../../reports/rebuildable-decomp-2026-12-02/REPORT.md),
[peer source entries](../../reports/peer-progress-2026-12-02/REUSE-NOTES.md),
[native-source comparison](../../reports/native-source-peers-2026-12-02/REPORT.md).
These are workspace-local references, not dependencies of a published source tree.

## Storage, isolation and working layout

At planning time, available disk space was 124,076,199,936 bytes, about 115.6 GiB.
Measure again before each substantial acquisition/import/build. Reuse existing
read-only inputs/toolkit, keep one canonical analysis database per module and
checkpoint changes without copying the full game. Forecast database, exports,
compiler scratch and artifacts separately before scaling. Retain at least 16 GiB
free as a working headroom target; adjust documented task budgets from measured
need without treating historical size limits as automatic permission gates.
Never delete pristine snapshots, historical evidence or user files to make space.
Clean only identified reproducible scratch under a recorded retention policy.

Proposed private layout under this project's ignored `work/private/`:

- `recovery-plan/`: input/module manifest, dependency/type/data graph, unresolved
  ledger, source-to-evidence mapping, metrics and artifact receipts.
- `analysis-projects/`: persistent databases and bounded checkpoints.
- `generated/`: raw exports, original data recovery and diagnostic output.
- `native-engine/`: reviewed canonical source, typed backends and CMake recipes.
- `builds/` and `validation/`: native artifacts, oracles and run evidence.

Retain existing private paths rather than destructively migrating them. Explicit
manifest links can connect old and new records. Only generic tools, authored
fixtures, plans and redacted reports enter Git; game bytes, addresses, derived
source/data, private manifests and diagnostics remain ignored. No force-add.

Use reviewed fail-closed analysis/compiler/guest profiles with read-only inputs,
hidden home/credentials/unrelated private data, network denial and bounded
time/memory/output. Compilation and execution remain separate. Never escalate
analysis, guest, recovered-code or test execution. Only separately reviewed fixed
host services may receive necessary host GPU/display access. Preserve all older
profiles; validate new controls and omission cases before use. Toolkit launchers
and Python environments are not an OS security sandbox.

No new game/package acquisition, keys, decryption, online title services,
publication or remote mutations. No subagents or cross-worker edits. Inspect
third-party code before execution; never run a downloaded setup/build script
merely because its README asks. Local work does not imply redistribution rights.

## Progress and next work item

Track each phase as planned, underway, passed or blocked with exact evidence.
Record discovered candidates, analyzed bodies, exported bodies, recovered data
objects/types, compiling units, linked dependency sets, validated behavior and
integrated execution separately. Always state denominator, exclusions and unknowns;
do not derive a CPU/game-completion percentage from functions or instruction forms.

Each milestone report includes commits, input/tool/source/artifact fingerprints
in private receipts, platform, commands, terminal results, negative controls,
resource/storage totals, skipped coverage, remaining blockers and the next
dependency set. Track source compiled only, original-oracle tests, native-only
tests and actual integrated game behavior as different evidence categories.

The next planned task is **phase 3, a native source-build scaffold**. Phase two
is complete as an accounted inventory, with explicit unresolved recovery work. Follow the latest
milestone report for the verified checkpoint and remaining dependencies; preserve
the seventeen-module project and independently checked bodies. Full startup
closure, semantic types and source-build acceptance remain open. Do not resume
the old small-function campaign as a substitute. No tool installation,
original-code run or background campaign starts automatically.
