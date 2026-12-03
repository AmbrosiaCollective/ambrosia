# Phase-two focused startup bodies and reference evidence

Status: second discussion milestone verified; work stopped for user review.
Phase two remains incomplete. The complete main-program context is retained;
no original game instructions execute and no native source-build scaffold starts.

| Verified result | Count |
| --- | ---: |
| Selected startup candidates | 32 |
| Accepted normal-flow bodies | 31 |
| Existing one-address placeholders expanded | 22 |
| Bodies established at previously unlisted targets | 9 |
| Independently matched instructions in accepted bodies | 827 |
| Accepted body bytes | 3,318 |
| Decompiled C candidates | 31 |
| Ghidra reference records | 314 |
| Independent direct dependency targets matched to Ghidra references | 69 of 69 |
| Shared initialized-data address candidates | 7 |
| Unresolved outgoing calls | 2 |
| Held body | 1 |

This is concrete function-body and reference progress beyond the earlier decoded
listing. The C outputs are decompiler candidates, not rebuilt, behaviorally
validated C++ or newly recovered source functions. Normal-flow body agreement
does not prove exception/cold-range ownership, original signatures, data layouts,
allocator ownership, concurrency behavior or all-input semantic equivalence.

## Scope and method

The user resumed phase two and requested another reviewable milestone. The
selected cluster contains the executable entry, both TLS callbacks and functions
reached through bounded startup dependencies. All three declared startup roots
are among the accepted bodies. Independent planning examined 128 nodes: 32 were
selected, 38 held for control-flow reasons, 58 left outside this batch's bounds,
and 50 dependency targets remained pending. Those counts and dispositions remain
private evidence, not silently omitted work.

Capstone and LLVM18 independently agree on instruction boundaries in the original
strict sandbox. The plan admits at most 32 targets, 8,192 instructions, 4 KiB per
extent and 64 KiB total original bytes. Local returns and direct outgoing tail
candidates have explicit dispositions. Unresolved outgoing jumps or conditional
flow escaping a candidate are held. Unknown outgoing calls remain dependencies;
no successful return/runtime behavior is assumed to have been tested.

The focused Ghidra service copies a fully hash-verified original generation into
a separate private state. It retains the entire original PE, initialized and
zero-fill data, types, symbols and seventeen-module project context. No byte
snapshots are remapped as replacement programs. The older main analysis/import
and sealed historical evidence remain untouched.

Ghidra disassembles only planned addresses with incremental/global auto-analysis
disabled. Its instruction lengths must match the independent plan, every
fallthrough must remain accounted for, and outgoing jumps require a justified
candidate disposition. Ghidra computes its own function address set; only exact
agreement permits body creation/update. Conflicts are held rather than forcibly
carved into a function. The one held main candidate has an outgoing jump whose
disposition is not justified by this pass. Its diagnostic is preserved; its body
is not counted as accepted.

For accepted bodies, the service exports instruction/body ranges, current
prototype spelling, references, incoming database references and a bounded C
candidate. Nonexecuting initialized-data references include a short byte prefix
and existing database type annotations. Those annotations are evidence, not
verified structure layouts or original variable names.

## Relationships and persistence

The accepted cohort has 314 Ghidra references: 62 unconditional calls,
37 unconditional jumps, 102 conditional jumps, 69 reads, 39 writes and five
read/write records. These are reference records, not distinct semantic callees
or original variables. The independent dependency graph records 88 outgoing
edges. All 69 directly encoded dependency targets match Ghidra reference targets;
named imports and two unresolved memory calls remain separately recorded.

Seven initialized-data addresses are referenced by more than one accepted body.
Their byte prefixes and users are retained. This is a shared-state candidate map,
not proof of seven distinct variables, object boundaries or nonoverlapping
storage. Sixty-three incoming database references are recorded; complete caller
coverage is not claimed because the rest of the program remains partially analyzed.
Unwind/handler metadata is joined where available, while exception semantics
remain explicitly unproven.

The focused pass saves successfully. Two independent read-only passes reproduce
all 31 accepted body ranges and reference records. All 31 C candidates are
byte-identical between those read-only passes against the completed saved context.
Seven candidates initially changed between interleaved body construction and the
first reopen, including newly available function names and global-data labels.
Those versions and their diffs remain preserved. The initial unstable comparison
failed audit; only the repeated read-only results qualify as reproducible
candidates. Stable decompiler output still does not prove its semantics or builds.

The final audit verifies exact original-byte and source/tool/request identities,
terminal results, all output hashes, independent instruction/address-set agreement,
explicit control-flow closure, all 61 active saved database/settings/cache files,
and every file in the original saved generation. The original remains unchanged.

## Qualification and isolation

The separate fixed service retains all 41 reviewed large-database guards and
bounds: 900/960 CPU seconds, 1,200-second parent wall, 1 GiB files, 2 GiB Java heap,
64 GiB AS, 8 GiB data/sampled RSS, 64 tasks and 512 FDs. Namespace isolation,
RO inputs/source, hidden credentials/GPU, denied networking, fixed executable
descriptors and kernel W+X denial remain. RSS is sampled, not a hard RSS cap.
Landlock/seccomp function ASTs match the earlier reviewed profile. Only fixed
single-program modes and script processing differ; prior guards are unchanged.

Six final-source plan tests pass through the original strict helper. All 41
focused guards and writable-script/request omissions pass on authored data.
The authored whole-PE fixture constructs three real bodies (17/100/37 bytes),
saves/reopens them and reproduces all three C candidates. No fixture code runs.

A wrong-byte negative control fails at its intended hash check despite Ghidra
returning zero; it never activates a checkpoint. An omitted-return control
exposed a baseline bug: both analyzers could agree on a truncated address set.
That invalid fresh fixture checkpoint is retained and excluded from qualification.
The correction explicitly checks fallthrough/jump closure and requires the
closure flag in the parent. The corrected control holds the truncated third
body, fails the required-body-count gate and activates no checkpoint. Genuine
fixtures still pass. The main executable was used only after final qualification.

| Linux x86-64 measurement | Wall | Sampled process-tree CPU | Sampled peak RSS |
| --- | ---: | ---: | ---: |
| Main focused body pass | 89.991 s | 91.48 s | 330,932,224 bytes |
| First read-only reopen | 84.684 s | 85.93 s | 244,015,104 bytes |
| Stable read-only repeat | 86.577 s | 87.96 s | 250,810,368 bytes |

No new dependency/package download, game acquisition, keys, decryption, remote
mutation, publication or timer occurred. Original campaign holds, source profiles
and sibling worker checkouts remain unchanged. The service never runs title or
recovered CPU code.

## Handoff and open work

Implementation qualification is committed at `c69de7f`. Generic tools/tests and
this redacted report are tracked. Exact plans, raw diagnostics, C candidates,
reference graph and the original/copy generation manifests remain private under
`work/private/phase2-014/`. The active focused project is in
`main-state/generations/startup-stable-reopen/projects/Recovery.gpr` under that
private directory. It contains the original whole-program context plus the
accepted body updates. The regular automatic campaign remains parked.

Full phase-two acceptance is still open: extend body coverage beyond this cluster,
resolve the held jump and indirect calls, establish exception/cold ownership,
verify actual shared data/types/layouts and signatures, and connect further code
and dependency regions. No source-only rebuild or native runtime equivalence is
claimed. The next useful recovery step is a small connected subset with reviewed
type/data contracts and dependency behavior; this milestone supplies candidates
and evidence rather than treating pseudocode as finished source. Work stops here
for discussion.
