# Phase-two first checkpoint and structural census

Status: discussion milestone verified; work stopped here at the user's requested
review point. Phase two has begun but is not complete. No source scaffold,
behavior rewrite or original game-code execution followed this milestone.

| Evidence | Verified result |
| --- | --- |
| Main listing | 407,503 decoded instructions, up from zero at import |
| Main defined data | 913,496 items, up from 913,083; not an original variable count |
| Persistence | Partial analysis saved and independently reopened; all 61 saved-tree files verify |
| Structural census | 17 modules, 116 sections: 17 code and 99 data sections |
| Candidate records | 309,175 Ghidra function records and 307,842 unwind ranges |
| Private census output | 624,243 candidate/root/reference rows with verified hashes |
| Main startup graph sample | 128 root samples; 354 direct-call, 15 direct-jump and 2,874 RIP-relative reference candidates |

## What changed and what it means

The complete main import is now a saved **partially analyzed** program. The listing
contains actual decoded instructions, PE data, and the applied analysis context;
this is more than an imported file. The first pass deliberately retains its
timeout flag. No complete semantic coverage or recovered source is claimed.

All 298,743 main function records still have one-address placeholder bodies and
prototypes containing undefined types. Decoded listing instructions do not mean
Ghidra has finished constructing their bodies or signatures. The next analysis
work must establish body coverage, non-unwind candidates, control-flow boundaries,
callers/callees and trustworthy types. No new recovered C++ function was produced
in this milestone.

The seventeen-module census combines the new main checkpoint with the previously
verified analyzed DLL snapshots, each pinned to its own receipt and hash. It does
not pretend all modules came from one completed auto-analysis pass. The active
shared project retains all seventeen inputs; the earlier imported baseline and
sealed historical evidence remain available.

## Structural findings

The main image has 299,257 unwind-described ranges. Of these, 298,742 starts match
Ghidra entries; all 515 missing standalone starts are chained records whose exact
begin/end/unwind triple matches another top-level range. This explains the loader
count difference. It does not prove semantic function ownership, cold-range
merging or independent-function totals. The main has one additional Ghidra entry
without an unwind start.

The main code section contains 99,875,174 virtual bytes. Unwind extents cover
92,353,193 bytes with no overlapping extents; 7,521,981 code-section bytes lack
unwind-range coverage. Those bytes have an explicit unresolved disposition:
possible leaf code, padding, tables and other candidates need investigation.
Unwind coverage is not decoded-instruction coverage or proof of a function total.
Every section records raw size, virtual extent, zero-fill, flags and a code/data
semantic-analysis disposition.

The main's declared entry/TLS/initializer tables contain 1,120 root references to
1,119 unique addresses. Only 391 root references currently match Ghidra entries.
The census retains every root candidate, including nonmatching ones, without
forcing function creation or assigning guessed semantic names. The sample covers
128 roots, including the entry and both TLS callbacks; 992 root references remain
unsampled. All samples stopped at a control boundary or explicit byte/instruction
limit, without byte resynchronization.

The bounded reference graph records encoded direct-relative calls/jumps and
recognized RIP-relative operands. Five sampled main references match import
slots. These are observed instruction/reference candidates, not a proven full
call/data graph. Arbitrary indirect calls, jump tables, vtables and ownership
remain unresolved. Across all modules, 308,891 prototype spellings contain
`undefined`; 284 do not. The latter are not thereby verified signatures.
Original source variable totals, structure layouts and semantic type recovery
remain unknown.

## Analysis, isolation and measurements

The main pass uses the unchanged reviewed large-database analysis profile:
300-second cooperative slice, 900/960 process CPU seconds, 1,200-second parent
wall, 1 GiB files, 2 GiB Java heap and existing privacy restrictions. Ghidra takes
387 seconds in its timed analysis region because cancellation is cooperative,
then exports and saves. Total wall is 560.952 seconds, sampled process-tree CPU
574.3 seconds, and sampled peak RSS 491,630,592 bytes on Linux x86-64. The timed-out
pass saves successfully; the independent read-only reopen retains identical
instruction/data/function counts, original-file identity and settings hash.
Both stages pass all 41 guards. The timeout remains an incomplete-analysis result.

No source/tool/guest profile changes were made to run this Ghidra pass. Missing
PDBs and timeout diagnostics are retained privately. No online symbols, package
acquisition, decryption, game execution or publication occurred. Current automatic
campaign holds, original reviewed profiles and sibling worker checkouts remain
unchanged. No source scaffold or phase-three work started.

The separate fixed census launcher reuses the byte-pinned reviewed data-inventory
bootstrap unchanged: all 14 guards, 512 MiB AS, 600/660 CPU, 8 MiB files, 64 FDs,
and denial of network/process/target execution. It mounts explicit hashed PE
inputs, function tables and metadata RO, plus inspected parser/LLVM source. Output
uses 4 MiB shards, an 8 MiB per-file bound, a sampled 256 MiB aggregate watchdog
and 660-second wall. Sampling is not a hard aggregate quota. The final real census
completes in 5.366 seconds, checks before/after source/input identities and verifies
returned hashes. LLVM decodes bounded bytes only; it never executes title code.

Seven focused tests pass through the original strict helper. They cover interval
union, chain alignment, duplicate function entries, shard bounds, bounded decode
cutoffs, signed RIP-relative targets and an independently authored encoded E8
call. The full authored PE census matches three unwind records and seven analyzed
functions, zero-fill, startup roots, its compiler-produced tail jump and data
references. Writable metadata fails before module processing and returns no census.

A baseline regression exposed cutoff-truncated instructions being mislabeled as
bad code. The counterexample fails on that baseline and passes with corrected
bounded lookahead. The initial tail-jump verification incorrectly expected a call;
that failed assertion and corrected evidence remain private. Generic tests and
actual fixture output distinguish the call/jump cases. Earlier results are
preserved, not silently replaced.

## Verified handoff and remaining work

The data-only milestone audit verifies terminal service results, guards, matching
original bytes, source/tool identities, exports, all candidate shards, section
extent accounting, inventory row counts, exact chain targets, known root matches,
and all active saved database/cache/settings files. It also checks the phase-zero
metadata identities, final strict tests, negative controls and unchanged launch
holds. Private evidence is under `work/private/phase2-013/`; the pinned main
analysis/reopen receipts remain under `work/private/main-import-012/native-state/`.
The active generation is `generations/phase2-analysis-reopen-001`.

The user-requested discussion milestone is complete. Full phase-two acceptance
is still open: construct and verify function bodies, finish code/data coverage,
resolve indirect/exception/cold edges, recover actual types/layouts/shared globals,
and extend the evidence graph beyond the bounded startup sample. Symbol/library
matches require independent verification before any substitution. Do not infer
those results from the census or launch an old campaign. Work stops here for
discussion.
