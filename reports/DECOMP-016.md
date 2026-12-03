# Phase-two comprehensive inventory goal

Status: phase-two inventory acceptance gate verified on 2026-12-03. All available
executable and relevant data regions have accounted dispositions; candidates,
proven boundaries, unresolved edges and remaining analysis are separately counted.
This completes the inventory gate in GOAL.md, not complete function/type recovery,
rebuildable game source or native startup. Phase three has not started.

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

Both real read-only exports pass: all seventeen current programs and the exact
sixteen analyzed DLL views pinned by the phase-two census. The selected graph uses
the current 47-body main context and those richer DLL views. Alternative mappings
remain preserved and separately identified; no datatype/body definitions from
different analysis generations are silently coalesced. Original input, project,
tool, adapter and processing-source identities verify before and afterward.

| Selected retained database records | Count |
| --- | ---: |
| Function records | 309,195 |
| Decoded instructions | 878,132 |
| Defined data items | 963,785 |
| Datatype annotations | 2,430 |
| Datatype field annotations | 4,695 |
| Mapped-source reference records | 838,354 |
| Symbols | 425,598 |

The main has 298,763 function records, twenty more than its earlier census.
These are database records, not a semantic function total. The selected function
records include 301,181 single-address bodies and 8,014 multiple-address bodies;
neither class alone establishes body correctness. All 47 independently qualified
bodies and their 996 instruction boundaries match the exported current context.
Their source signatures and exception/cold ownership remain outside that proof.

## Joined graph and explicit remaining work

The joined recordset graph scopes addresses by module/image identity and types
by module plus analysis view. It links complete raw recordsets rather than copying
them into an ambiguous global address space. Parent/source/input/output hashes,
record counts, byte counts and module coverage are checked. An independent audit
walks every region partition in order and checks for gaps/overlap, original raw /
zero-fill boundaries, section execute flags, file/image extents and exact totals.

The final graph and candidate catalogs reproduce byte-identically when rerun
with sealed driver/parser/bootstrap source snapshots. The data-only join reuses
the unchanged fourteen-check census bootstrap: 512 MiB AS, 600/660 CPU seconds,
8 MiB files, 64 FDs and 660-second parent wall. Return shards stay at 4 MiB, with
a sampled 256 MiB aggregate-output watchdog and checked return bound. No original
PE executable is mounted for this join. Two authored join tests, the two-module
integration case, writable-metadata omission, wrong-body-boundary and missing-
closure controls pass. The overall new authored test count is sixteen methods.

| Explicit inventory backlog | Count / disposition |
| --- | --- |
| Distinct function records across retained views | 309,200 |
| Function-or-unwind-start candidates | 310,675 |
| Those candidates without independent boundary proof | 310,628 |
| Additional relocated code addresses without proven entry identity | 46,112 |
| Observed computed calls with runtime targets unverified | 11,558 |
| Prototypes containing undefined types | 308,911 |
| Other prototype spellings, still not semantically qualified | 284 |
| Local declared import/export matches, behavior unverified | 467 |
| Import bindings to providers outside the available module set | 1,457 |
| Observed TLS-shape / thunk-name conflict instances | 4 |
| Original function/variable totals; unseen runtime-edge total | Unknown |

Candidate starts include chained/cold ranges and are not distinct proven
functions. Additional code addresses may be interior/jump-table targets or leaves;
they are not added to a function-body total. Datatype/data/symbol annotations are
not original source types, variables or names. Static binding matches are not
tested native replacements. Nonrelocated pointers, dynamic dependencies,
exception ownership, aliases, atomics, concurrency and source semantics retain
explicit unresolved dispositions. The TLS writer/consumer contract is a scoped
static result, not all-input or runtime equivalence.

The acceptance audit exposed an earlier DLL-view selection error: an accepted
older reopen did not contain the later analysis already retained in the census.
That export and preliminary join are preserved but excluded from final acceptance.
The correction verifies the exact census-pinned origin and per-module instruction,
data and function coverage. The old real selection is now rejected before guest
entry; its baseline acceptance and corrective source snapshots remain available.
Every corrected DLL instruction/data count matches its pinned baseline.

Historical sources are verified byte-for-byte, including two launcher files
recovered from local Git objects. They are data only: this does not qualify
resuming old analysis or executing those sources. The historical-data reader has
two strict tests rejecting changed source history and changed projects.

| Linux x86-64 measurement | Wall | Sampled process-tree CPU | Sampled peak RSS |
| --- | ---: | ---: | ---: |
| Current seventeen-program read-only inventory | 804.740 s | 815.17 s | 315,019,264 bytes |
| Correct census-pinned DLL inventory | 164.865 s | 166.88 s | 325,447,680 bytes |
| Sealed join and return validation | 12.643 s | Not separately sampled | Hard 512 MiB AS profile |

The current inventory records 3,526,143 decoded instruction bytes and 5,823,544
defined-data bytes across selected views. These are listing statistics, not proof
of semantic byte coverage. Downloads total zero bytes. Canonical preservation verifies 373 input-recordset files
(923,887,398 bytes) against the graph index. The private
evidence manifest covers 1,843 files totaling 1,658,182,718 bytes
(about 1.54 GiB), excluding its own manifest/completion receipts.
Free space is 110,827,610,112 bytes (about 103.22 GiB), above the
retained 16 GiB floor. The private completion receipt records exact hashes.

## Acceptance and handoff

The authoritative private graph is
`work/private/phase2-016/final-inventory-sealed/inventory/graph.json`; its SHA-256 is
`ff9def3ff98377eb3ae145bb9575021a5c682e3d6b42aaa31d9a166845eb940f`.
Its sibling catalogs and input manifest connect region, metadata, current database,
exact archived DLL and earlier census recordsets. `acceptance-audit-sealed.json`
records the independent final gate. Source snapshots, fixtures, corruptions,
failed attempts and superseded views remain private; no game-derived records
enter Git. Generic source qualification first checkpointed at `e0c1fb7`.

Phase three is the next planned task: construct a source-build scaffold around
connected recovered dependencies and native interfaces, with unresolved work
failing visibly. It is not started by this completed phase-two goal. The old
automatic campaign remains parked; no timer or new original-code run is armed.

## Isolation, preservation and local state

No packages, game acquisition, keys, decryption, network services, publication,
timers or sibling-worker changes. Analysis/tests run under the default outer
sandbox. The current workspace tool mount is read-only; private temporary
analysis output is saved to the canonical decomp checkout by separately approved
trusted file-copy steps. Those steps execute no analysis, guest or test payload.
The active goal is recorded in GOAL.md and private ACTIVE-GOAL.md. Original
profiles, raw failure evidence, snapshots and the 47-body project are preserved.
Implementation, tests and the acceptance report are local. Inventory completion
does not claim a source-only executable, window, rendered game menu or gameplay.
