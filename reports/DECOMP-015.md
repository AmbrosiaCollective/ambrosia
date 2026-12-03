# Phase-two TLS callback bodies and storage contracts

Status: third requested discussion milestone verified; stopped for user review.
Full phase two remains incomplete. No phase-three scaffold, game execution,
source-only startup or menu claim is made.

## Concrete progress

The main TLS initializer consumes a read-only table containing fifteen nonzero,
distinct executable targets. All fifteen entries and one required tail dependency
now pass independent instruction/body agreement in the complete program context:
sixteen additional normal-flow bodies, 169 instructions and 919 body bytes.
Each has a decompiler C candidate. The earlier thirty-one bodies are retained
through a verified context handoff and rechecked in the extended context.
The focused union is forty-seven distinct normal-flow bodies: 996 instructions
and 4,237 body bytes across both cohorts. Their 340 reference records are saved.
These counts describe focused evidence, not a percentage of the engine recovered.

The two previously unresolved memory calls use the same PE load-config control
flow guard dispatch cell. Its initial image stub jumps through the target register.
The initializer's initial callback set is now the fifteen table entries. The
cleanup callback still consumes dynamically populated pointers. This identifies
the dispatch mechanism without claiming that all runtime targets are resolved,
that the loader never changes the dispatch pointer, or that callbacks execute.

The earlier held tail target is an independently decoded normal import thunk
for CloseHandle. Its library/name come from the original import table. The held
Ghidra body is not counted as fixed: the existing focused closure rule does not
admit that computed import jump. No guessed prototype or successful stub replaces
it. A new callback's missing direct-tail dependency was handled by independently
decoding and establishing that real callee before its caller.

## Data and type evidence

Seven shared data addresses now have per-instruction access-width, read/write,
address-forming and locked-prefix records. Six observed spans are virtual
zero-fill; one is a raw-backed pointer cell. They are not seven proven source
variables. The PE TLS index field identifies a four-byte index read by both TLS
callbacks. Public declarations independently establish the TLS directory field
offsets and the load-config dispatch-field offset.

The observed TLS block has a one-byte initialization flag at offset eight and
an eight-byte callback-node head at offset sixteen. The cleanup consumer reads
a four-byte count at node offset zero, an eight-byte next pointer at offset eight,
and eight-byte callback slots beginning at offset sixteen. It decrements the
count before the signed exit check and visits callback slots in reverse. These
are consumer constraints; writer coverage, capacity, allocation/lifetime,
exception behavior and original semantic types remain unverified. The next useful
dependency is callback registration and its allocation/error/cleanup paths.

The initializer loop's table endpoints, pointer stride, null checks, dispatch cell
and back edge are checked against the independently decoded instructions. The
cleanup consumer's index arithmetic and field widths are likewise checked.
Four corrupted observations are rejected: wrong count width, callback stride,
table end and dispatch slot. The exact graph/contracts and original addresses
stay private. No broad signature/type assignment is forced into Ghidra.

The public layout reference is the existing pinned Wine winnt.h at revision
`ff2631c6ed3d1721cd050d951671c307ade32b90`, SHA-256
`5f4f2aecceedc17ade05952b8d3737a3a1ee1eee25242afa78c62d1c98538c91`.
The fixed-width prefix declarations are parsed independently to derive offsets,
rather than checking two copies of a hardcoded constant. The pristine snapshot
and provenance receipt remain unchanged. No source was downloaded or ported.

## Qualification, persistence and failure evidence

`tools/snapshot_focus_origin.py` is a data-only context handoff. It verifies
accepted saved-generation/core/source/tool/adapter identities, hashes all origin
files and copies the exact project bytes into fresh private state. Program data,
types and the seventeen-module context are retained; tooling cache/settings start
empty to avoid stale compiled scripts. The receipt explicitly records a context
snapshot and accumulated focused-body ledger, not complete auto-analysis.
It never edits historical receipts or runs Java, original or recovered code.

Two strict model tests pass, including changed-database and changed-source
rejection before export. The authored two-module project then constructs three
bodies, saves and reopens from the exported context with all three retained.
Only after that qualification is the real thirty-one-body context handed off.
The focused Java script, source identities and all forty-one reviewed guards
remain unchanged.

`tools/startup_storage.py` runs with the original strict read-only input/profile,
512 MiB AS and bounded output. Capstone/LLVM independently match the observed
instruction boundaries; LEA is recorded as address formation, not a memory read.
Three authored tests cover raw/zero-fill boundaries, read-only callback-table
constraints and dispatch-cell identity, including malformed/wrong-slot controls.
All five new test methods pass. Four additional contract-corruption controls
operate on recorded decoded observations without executing input code.

A first static probe failed because it treated zero-fill as file-backed; the
corrected probe preserves that distinction. The first all-fifteen callback pass
accepts fourteen but holds a direct tail whose callee lacks a Ghidra function.
The required-count gate rejects that checkpoint and does not activate it. The
corrected sixteen-body plan includes the independently decoded dependency first;
the all-sixteen gate succeeds without changing the closure rule or lowering the
threshold. A private orchestration path error after successful construction is
also preserved; subsequent work reads the authoritative accepted receipt and
resumes with read-only inspections, without repeating construction.

All sixteen new body ranges, instruction/reference records and C candidates
reproduce across two read-only passes. Their candidates also match construction.
The earlier thirty-one bodies are rechecked and saved in the extended project,
then reopened read-only: ranges, instruction/reference records and all thirty-one
C candidates match the preceding milestone. A final byte-verified context
snapshot explicitly retains all forty-seven entries and all seventeen modules.
No disjoint function-range or exception/cold ownership completeness is inferred.

The final audit passes terminal results, all forty-one guards for each real pass,
source/core/output identities, database hashes, callback-table/body graph joins,
consumer contracts, negative-control dispositions and before/after origin hashes.
Its first attempt expected the newer runner's stop-reason field in an original
strict-helper receipt. That schema error is preserved; the correction checks the
known original schema's timeout/exit/limit fields explicitly. It does not rerun
analysis or relax any analysis-stage acceptance gate.

| Linux x86-64 check | Wall | Sampled process-tree CPU | Sampled peak RSS |
| --- | ---: | ---: | ---: |
| Sixteen-body construction | 89.642 s | 91.11 s | 328,646,656 bytes |
| First callback read-only reopen | 85.193 s | 86.53 s | 247,226,368 bytes |
| Second callback read-only reopen | 83.904 s | 85.25 s | 247,717,888 bytes |
| Earlier-cohort retention/save | 91.143 s | 92.66 s | 330,817,536 bytes |
| Earlier-cohort read-only reopen | 86.334 s | 87.66 s | 244,977,664 bytes |

The reviewed service retains its 900/960 CPU, 1,200-second wall, 1 GiB file,
2 GiB heap, 64 GiB AS, 8 GiB data/sampled RSS, 64-task and 512-FD bounds, plus
read-only inputs, hidden credentials/GPU, network denial and kernel W+X denial.
RSS remains sampled rather than a hard cap. No profile permissions change.

The sealed private evidence contains 873 files totaling 3,247,538,422 bytes
(about 3.02 GiB), excluding its own manifest/completion receipts. There are
114,726,731,776 bytes free (about 106.85 GiB), above the retained 16 GiB floor.
Downloads total zero bytes. Historical failures and snapshots are preserved.

## Commands and local handoff

Generic implementation qualification is committed at `992cfcb`. Static tests
and plan preparation use `autonomy.strict.command` and `autonomy.processes.run`
with the original workspace `scripts/isolation_bootstrap.py`, read-only reviewed
source, read-only input and the existing Capstone mount. Exact isolated commands,
terminal results and source/input hashes are private receipts.

The explicit handoff is reproducible with:

```sh
python3 -I tools/snapshot_focus_origin.py \
  --base work/private/main-import-012/native-state/attempts/phase2-analysis-reopen-001/saved-generation.json \
  --focused work/private/phase2-014/main-state/attempts/startup-stable-reopen/saved-generation.json \
  --output work/private/phase2-015/main-origin
```

Each body/reopen pass uses `python3 -I tools/run_focused_analysis.py`, the pinned
seventeen-module bundle/toolchain/bridge, explicit original-input plan and fresh
private state. Callback construction requires sixteen accepted bodies; its two
follow-ups use `--mode inspect`. The previous-cohort recheck requires thirty-one
accepted bodies with its earlier held body still excluded. Exact invocations
and plans remain under `work/private/phase2-015/`.

The final project is
`work/private/phase2-015/final-context/generations/context/projects/Recovery.gpr`.
Its explicit handoff receipt is `final-context/attempts/context/saved-generation.json`
under that private milestone directory. The active rechecked startup state remains
in `retained-startup-state`; callback reproducibility evidence remains in
`callback-closure-state`. `startup-contracts.json`, `connected-evidence-graph.json`,
`evidence-manifest.json` and `completion.json` join the exact evidence. The old
campaign stays parked. Stop here; next work is callback registration/writer and
allocation/error/lifetime recovery, rather than treating C exports as native source.

No new dependencies, packages, keys, decryption, remote mutation, publication,
timer, original-code execution or host integration is introduced. Earlier
profiles, campaign holds, pristine inputs, evidence and sibling workers are
preserved. Analysis/test execution never escalates. Source compilation,
differential behavior, exception ownership, integrated startup, graphics/menu
and other host-platform checks are outside this milestone and remain untested.
