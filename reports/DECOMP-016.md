# Phase-two comprehensive inventory goal

Status: active completion goal, authorized on 2026-12-03. Continue until the
phase-two acceptance gate in GOAL.md is verified. Earlier discussion stops are
superseded; phase three and remote publication remain outside this goal.

## Verified structural accounting

The unchanged strict sandbox accounts for all seventeen pinned native modules
and 116 sections. Disjoint partitions reconcile every physical-file and virtual
image byte. Headers, mapped section extents, initialized data, zero-fill, raw
tails, image gaps and file overlays remain distinct. Structural coverage does
not establish semantic code/data recovery.

| Section disposition | Bytes |
| --- | ---: |
| Independently verified normal-flow bodies | 4,237 |
| Unverified unwind-covered code candidates | 94,178,554 |
| Unclassified code-region bytes | 7,927,417 |
| Initialized data, semantics pending | 22,743,552 |
| Zero-fill data, semantics pending | 64,833,973 |

The 47 verified bodies remain separate from baseline function records and
unwind candidates. No original function/variable total or completion percentage
is inferred. The region ledger contains 580,835 partition rows. Six authored
tests pass, including overlap, gaps, invalid extents, missing closure/provenance,
conflicting body ownership and complete file/image/section reconciliation.

## Metadata and connected startup evidence

Fresh enumeration records 1,924 normal import bindings, 2,601 exports, nineteen
declared startup roots, 1,132 annotated callback slots, 1,475 chained-unwind and
3,483 handler relationships, plus 606,598 relocation sites. All observed nonzero
relocations are DIR64; 534,197 initial values point into executable sections and
72,401 point into data or image gaps. These are address candidates, not proven
function entries or executed calls.

The 17,780 consecutive read-only code-pointer runs are explicitly unverified
array/vtable/initializer candidates. RTTI identity, nonrelocated pointer coverage,
runtime reachability, callback signatures and object boundaries remain unknown.
Four authored metadata tests pass; malformed blocks fail rather than disappearing,
and duplicate sites disable order-complete candidate enumeration.

The callback registration writer is independently decoded: 41 instructions,
152 bytes. It agrees with the cleanup consumer's count, next-pointer and slot
layout, uses an embedded first node, requests 256 bytes for overflow nodes and
tests equality with count thirty. Named malloc/free import thunks and zeroed
initial TLS fields are checked independently. The ordinary prepend/failure/
cleanup path is recorded, with four corruption controls rejected. Invalid-count,
reentrancy, exception and concurrency behavior remain unproven. This new routine
is not counted among the 47 persisted Ghidra-agreed bodies.

## Retained database export

The separate read-only inventory script reuses the exact reviewed large-database
guard and all 41 checks. No guard, guest execution permission or old source
profile changes. Original images/toolkit/scripts are RO, project originals are
hash checked, and only private copies/cold tooling caches are writable. Existing
900/960 CPU, 1,200-second wall, 64 GiB AS, 8 GiB data/sampled RSS, 2 GiB heap,
64-task, 512-FD and 1 GiB file bounds remain. RSS is sampled, not a hard cap.
New data exports use 4 MiB shards, 64 KiB rows, 768 MiB/module and 1 GiB total
source-enforced return limits; these are not filesystem hard quotas.

Self-check and writable-script/request omission controls pass. Two authored
two-module exports reproduce byte-identically from cold caches. Saved function
ranges, PE layouts and source-authored pointer relocation pass independent goldens;
three corruptions are rejected. Two parent return-gate tests reject incomplete
row accounting, wrong request identity and unrequested modules.

The fixture deliberately retains unknowns. Its known pointer has relocation
evidence but no database reference. An initial golden incorrectly assumed that
reference existed; the failed check is preserved. The exporter now enumerates
all mapped reference sources, including undefined memory, and absence is not
filled with an invented database edge. A TLS-directory-shaped database structure
has a thunk-like name inconsistent with the pinned public declaration. The
inventory preserves that conflict rather than promoting names to source truth.

The real seventeen-module database export is in progress. It exports current
body ranges, prototypes, defined data, types/fields, instructions, mapped
references and symbols without auto-analysis, code execution or pseudocode
generation. All original input/project/source identities must verify before and
afterward. Full phase-two acceptance is pending the completed export, joined
evidence/unknown graph and final acceptance audit.

## Isolation, preservation and local state

No packages, game acquisition, keys, decryption, network services, publication,
timers or sibling-worker changes. Analysis/tests run under the default outer
sandbox. The current workspace tool mount is read-only; private temporary
analysis output is saved to the canonical decomp checkout by separately approved
trusted file-copy steps. Those steps execute no analysis, guest or test payload.
The active goal is recorded in GOAL.md and private ACTIVE-GOAL.md. Original
profiles, raw failure evidence, snapshots and the 47-body project are preserved.
Current implementation and tests remain local; phase-two completion is not yet
claimed in this in-progress report.
