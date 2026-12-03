# Ambrosia decompilation workspace

This is the independent, local decompilation track. The sibling native-menu
worktree and build/launch checkout belong to their existing workers.

- Use CLI tools only. No publication or remote mutations without task-specific
  user instruction. No subagents without an explicit delegation request.
- Keep executable bytes, addresses, disassembly, recovered title-derived source,
  private manifests, compiled probes and raw diagnostics under ignored `work/`.
  Never stage them, including force-add. Private recovery is not an upstream PR.
- Generic analysis tools, synthetic fixtures and redacted reports may be committed.
- Inputs are read-only. Pin the image fingerprint and tools before analysis.
  No package acquisition, decryption, keys or online title services.
- Inspect executable code and imports before running it. Use the enclosing
  workspace's reviewed strict isolation launcher with default outer permissions.
  Never escalate analysis, guest, test or recovered-code execution.
- The fixed compiler probe reuses the pinned original compiler filter/limits.
  It only builds two reviewed C++ sources and never runs output. Pass its
  fail-closed guard and writable-source omission before using compiled output.
- A recovered leaf must be independently reviewed, bounded and fingerprinted.
  Gate execution on input/source/artifact hashes. Never map W+X memory; use a
  private RW-to-RX transition and validate final permissions before entry.
- Record actual original-versus-recovered comparisons separately from synthetic
  format tests. A finite corpus does not prove all-input equivalence, establish
  a function's original name/type, or verify integration with the game.
- DECOMP-002's separate fixed Ghidra service uses RO toolkit/JDK/script/input,
  Landlock execute allowlisting, network denial and documented resource bounds.
  Its inspected interpreter cache adapter uses page-wise RW/RX transitions in
  one fixed 16 MiB window; kernel WX denial stays active. Validate its guards,
  writable-script omission and authored end-to-end fixture before readiness.
  This does not change the compiler or original strict guest/test profiles.
- The user requested construction before execution. Preserve both launch holds;
  no retail analysis campaign, timer or background process starts during build.
- The user subsequently authorized the first bounded run. DECOMP-003 preserves
  the original Ghidra guard and adds ghidra_large_guard.py after its real import
  hit the 64 MiB file cap. Only the file cap and matching assertion rise to
  256 MiB; all 32 controls and other limits remain. The isolated parent admits
  this bound only for that fixed service. Compiler and strict guest limits stay
  unchanged. Full synthetic qualification precedes its use.
- Reviewed-target analysis now sends Ghidra only a private at-most-64-byte
  snapshot after original-image and independent decoder checks. Preserve exact
  byte/address provenance; never commit snapshots or claim whole-image caller
  coverage from them. The native differential harness always rechecks and reads
  the original executable. No CPU budget increase is implied by this change.
- The active recovered-source startup goal authorizes further reviewed static
  analysis and bounded recovery probes. The old automatic campaign stays parked
  until its changed source is requalified; manual probes have their own gates.
- DECOMP-005's manual TLS oracle uses the unchanged strict sandbox. Its exact
  reviewed 102-byte dispatcher runs with controlled callback/data cells in one
  private 32 MiB anonymous reservation, with only its first page made RX. The
  fixed compiled test bridge temporarily installs a private GS context and
  verifies/restores the previous context. A synthetic roundtrip and model tests
  precede original entry. Only four fixed instrumented callbacks execute, not
  title initializers. Input, instruction/branch, source, tool and ELF identities
  gate use; no profile permissions/resource limits change. Recovered engine
  logic stays portable and calls native callbacks directly.
- DECOMP-006 adds the separate compiler-only tools/build_core.py for the private
  native source project. It accepts only the pinned fixed library-only CMake
  recipe and hashed bounded source tree: 32 files, 1 MiB/file, 4 MiB total.
  Original compiler namespace/filter and 2 GiB AS, 45/50 CPU, 64 MiB files,
  128 FDs and 60s/command remain. Sixteen guards precede syntax/configure/build;
  syntax errors stop later stages. CMake try-compiles static libraries and no
  output is run. Read-only sources, hidden credentials/game/GPU and network
  denial remain. A writable-source omission, manifest/command-injection and
  malformed-source controls pass. Returned archives are capped at 1 MiB.
  Preserve the older compiler helpers and all guest/test profiles unchanged.
- The manual CRT oracle executes the exact reviewed 369-byte entry routine
  with 19 fixed instrumented dependencies in private RX pages. Test-only
  trampolines substitute dependency entrypoints; the original routine bytes
  are unchanged. Controlled nonreturn exits use a bounded native test escape.
  This is a component oracle, never live game entry or structured-exception
  equivalence. It retains the original strict guest limits and all hash gates.
- DECOMP-007's manual options oracle executes a closed four-function chain,
  59 original bytes total, without dependency stubs or byte patches. Preserving
  relative addresses needs a measured 179,904,512-byte private anonymous virtual
  reservation, within the unchanged 512 MiB AS profile. Check current AS headroom
  before reservation. Only code pages become private RX; the two controlled
  aligned words stay RW/nonexecuting. No concurrency/MMIO/fault-order proof.
- tools/build_components.py is the separate bounded multi-unit compiler profile.
  Preserve build_core.py unchanged. The new profile admits at most sixteen
  manifest-listed C++ units, each listed once, with validated safe paths and an
  exact generated library-only CMake recipe. Existing 32-file/1MiB-per-file/4MiB
  source and 1MiB archive bounds remain. Sixteen guards run in the same namespace
  before every fixed command; syntax checks cover every unit before CMake.
  Source/scratch inode aliases are denied. Original compiler isolation/filter,
  resources, RO inputs and no-output-execution scope remain. Writable-source,
  path/command/coverage and later-unit syntax controls validate fail-closed use.
  Guest/test profiles remain unchanged and execution is never escalated.
- DECOMP-008 prepares a separate fixed static batch service. At most 32 target
  bodies, 4 KiB each/64 KiB total, are packed without rewriting instructions and
  remapped only inside Ghidra's program model at their original addresses. A
  bounded read-only plan supplies independently decoded instruction extents.
  No original code executes. Preserve historical services; retain large-import
  resources, Landlock executable descriptors, seccomp, W^X and privacy controls.
  Six added snapshot/plan bound/hash/RO checks make 38 guards before Java.
  Validate guards, writable-script/plan omissions, authored branch/call batch,
  cache reuse and independent boundary/flow rejection before real static use.
  Missing program data/dependencies remain explicit; pseudocode is evidence,
  never automatic executable recovery or a startup-equivalence claim.
- DECOMP-008's record oracle uses the unchanged original strict guest profile.
  Two reviewed 40-byte void initializer entries execute without patches or
  dependency stubs in one private anonymous reservation capped at 32 MiB
  (measured 27,594,752 bytes). Only their code pages become private RX; two
  controlled records and surrounding guards remain private RW/nonexecuting.
  Exact input/unwind/byte/instruction/store-order and width gates precede entry.
  Native/probe syntax checks, guarded builds and a synthetic model check must
  pass first. Scope is ordinary aligned record stores and repeated calls; no
  concurrency, MMIO, fault-order, semantic-name or full-startup proof is implied.
- DECOMP-010 qualifies a separate data-only input inventory profile. Only the
  fixed `/review/phase0_inventory.py scan` entry is admitted. Original strict
  isolation, 512 MiB AS, 8 MiB file output and 64 FDs remain; CPU rises to
  600/660 seconds and parent wall ceiling to 3,600 seconds for hashing the
  measured 224 GB existing input tree without copying it. All fourteen guards
  and the authored fixture pass; a writable-source omission fails before
  inventory entry. Parser tests use the unchanged strict helper. No target code,
  Ghidra campaign, host GPU/display capability or execution escalation is added.
  Preserve original profiles, failed attempts and private target output.
- DECOMP-011's separate persistent whole-module service keeps original profiles
  unchanged. Fixed Ghidra/JDK/scripts and complete explicit PE inputs are RO;
  project/settings/cache generations are private and hash checked. Forty-one
  fail-closed guards precede Java. A measured Function ID worker failure required
  a hard 64-task limit; two analysis CPUs, 64 GiB AS, 8 GiB data/sampled RSS,
  2 GiB Java heap and 512 FDs remain bounded. CPU is 900/960 seconds per process,
  parent wall at most 1,200 seconds and analysis slices 1–300 seconds per program.
  Normal files stay 256 MiB; a separately qualified 1 GiB database profile may
  be selected after a measured file-limit failure. Inputs stay 256 MiB and each
  inventory export stays 64 MiB. State has a sampled 32 GiB storage bound and
  16 GiB free-space floor, not a hard quota. Validate authored import/reopen/resume,
  omission, timeout, signature/data/function and stale-state controls before
  real-module use. Never overlap Java stages against the same pinned toolkit.
  No guest/game execution, networking, GPU access or old campaign is added.
- DECOMP-012 adds the separate import-only `ghidra_whole_import_guard.py`, selected
  by `--long-import`. Its 3,600/3,660 CPU seconds, 5,400-second maximum parent wall
  and 1 GiB files address the measured incomplete 900-second/239.9 MB import.
  All other reviewed whole-module restrictions remain unchanged, including
  64 GiB AS, 8 GiB data/sampled RSS, 2 GiB Java heap, 64 tasks, 512 FDs, RO inputs,
  fixed executable descriptors, hidden credentials/GPU, denied network and W+X.
  Both parent and guard reject auto-analysis in this profile. Seventeen model
  checks, all 41 guards, writable-script/request omissions and an authored
  import/read-only reopen pass before real use. Earlier guards and sealed
  phase-one state stay unchanged. Use fresh state for changed source identity;
  the requested follow-up stops after verified main import and reopen.
- DECOMP-013's fixed `run_census_isolated.py` reuses the byte-pinned reviewed
  data-inventory bootstrap unchanged (14 guards, 512 MiB AS, 600/660 CPU, 8 MiB
  files, 64 FDs, denied process/network execution). It mounts explicit hashed
  PE inputs/function tables/metadata and parser source RO, with private output.
  Four strict tests and authored full-census/hash/zero-fill/root checks pass;
  writable metadata fails before module processing. Return artifacts are
  hashed, 4 MiB sharded/8 MiB per file with a sampled 256 MiB output watchdog
  and 660s wall. No target code executes; LLVM only decodes bounded root bytes.
  Structural candidate intervals and prototype spellings are not semantic
  function/type proof. Preserve earlier profiles and recorded failure evidence.

- DECOMP-013's completed discussion milestone adds seven strict census tests,
  including a baseline-negative cutoff regression and an encoded direct-call
  golden. The final census and writable-metadata omission pass again. Main
  partial analysis saves/reopens with a retained timeout flag; listing instructions
  are not recovered function bodies. The user requested stopping at this milestone.
  Do not interpret it as full phase-two completion or auto-launch further work.
- DECOMP-014 adds the separate fixed focused full-program service. It retains
  all 41 large-DB guards, fixed executable descriptors, privacy/network/W+X
  restrictions and 900/960CPU, 1200wall, 1GiBfile, 2GiBheap, 64GiBAS, 8GiBdata /
  sampledRSS, 64tasks and512FD bounds. Only pinned focused script/single-program
  modes differ. It copies a fully hash-verified origin generation; never edits
  that origin. Explicit plans are independently decoded in the original strict
  sandbox (32 bodies, 8192 instructions, 4KiB/body, 64KiB total original bytes).
  General auto-analysis stays off. Body agreement must include exact instruction
  lengths and explicit closed fallthrough/jump checks, not address sets alone.
  Six strict plan tests, all41guards, script/request omissions, genuine authored
  body save/reopen and byte/omitted-return controls pass. A baseline truncated-
  return acceptance bug is preserved; the correction rejects it without activation.
  Original profiles, old campaign holds and sibling workers remain unchanged.

- DECOMP-014's second discussion milestone is verified: 31 accepted normal-flow
  bodies, saved reference evidence and C candidates reproducible across two RO
  passes. One candidate body and two calls stay held/unresolved. All origin files
  remain unchanged. The user requested a milestone review stop, so stop here;
  do not equate these candidates with semantically recovered/rebuildable source
  or completed phase two. A later explicit continuation can resume this track.

- DECOMP-015 qualifies the data-only `snapshot_focus_origin.py` handoff. It checks
  accepted receipt/core/source/tool/adapter lineage and every origin file, copies
  the exact program project into a fresh private context, and starts empty tooling
  settings/cache. It preserves program data/types and accumulates an explicit
  focused-body ledger; it does not claim complete analysis or edit an old receipt.
  Two strict model tests, changed-source/database controls and the three-body
  authored focus/save/read-only reopen pass before real use. The focused Java
  service, all41 guards and every isolation/resource profile stay unchanged.
  `startup_storage.py` is static input analysis under the original strict helper;
  three authored storage/dispatch/table checks pass. Zero-fill, raw backing,
  consumer access widths and public ABI fields remain separate evidence. Never
  promote those observations to writer, lifetime, signature or runtime proof.

- DECOMP-015's third milestone is verified: sixteen additional bodies, including
  all fifteen initial TLS-table callbacks, reproduce across two read-only passes.
  The earlier thirty-one bodies/references/C candidates are unchanged in the
  extended context; forty-seven distinct bodies are retained in the final
  byte-verified context snapshot. Consumer layout and dispatch classification
  do not resolve dynamic cleanup targets, writers, capacity or lifetimes. The
  original import-tail body remains held. Stop for user review; phase two stays
  incomplete and no phase-three build or old campaign begins automatically.

- On 2026-12-03 the user activated completion of phase two. This supersedes
  the earlier discussion-milestone stops. Continue local inventory/evidence work
  until all available executable/relevant data regions have accounted dispositions
  and candidate, proven, unresolved and remaining analysis are separately counted.
  Unknown semantics stay explicit; candidate C is not recovered source. No phase
  three, old campaign or remote publication is authorized by this goal. Preserve
  the 47-body context and all earlier evidence. Analysis/tests remain under the
  default outer sandbox and reviewed isolation. If the canonical checkout remains
  read-only, run analysis in private temporary output; separately approved trusted
  file-copy/Git steps may save reviewed results. Never escalate analysis or tests.

- DECOMP-016 completes the requested phase-two inventory acceptance gate. All 17
  modules and 116 sections have exact accounted byte dispositions, raw database
  and PE metadata recordsets, module/view-scoped identities and a joined unknown
  ledger. All 47 body proofs persist; full source/type/function recovery is not
  inferred. Generic static tools use unchanged strict controls. The data join
  reuses the byte-pinned 14-check census bootstrap: 600/660 CPU seconds, 512 MiB AS,
  4 MiB shards and checked/sampled 256 MiB return bounds. Read-only Ghidra inventory
  reuses the exact 41-guard profile and original resources; its separate fixed
  script has source-enforced 768 MiB/module and 1 GiB total return bounds, not
  filesystem quotas. Historical source snapshots qualify only immutable data
  reads, never executing old code or resuming its analysis. Preserve all profiles,
  original projects, source snapshots, failures and superseded views. The exact
  census-pinned DLL view and per-module coverage gate are mandatory for final
  acceptance. The completed goal ends here; phase three and the old campaign do
  not start automatically. No remote publication was authorized.
