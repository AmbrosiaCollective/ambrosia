# Phase-two first analysis and structural census

Status: in progress. User authorized phase two and requested stopping after a
reasonably large reviewable milestone. This bounded milestone is: save and verify
main-module auto-analysis progress, reopen its checkpoint, and produce a pinned
structural code/data/prototype census for all seventeen modules with candidate,
coverage and unresolved-analysis dispositions. It is not full phase-two acceptance.
No source scaffold, behavior rewrite or original game-code execution is included.

Preserve the successful full import, earlier sealed evidence, sibling workers and
all original isolation profiles. First run uses the unchanged reviewed large-DB
analysis profile: 300-second cooperative analysis slice, 900/960 process CPU,
1,200 parent wall, 1 GiB files, 2 GiB JVM heap and existing privacy restrictions.
Timeouts and scheduler limitations remain explicit; successful save/reopen and
input/source/artifact checks are required before reporting retained progress.

The structural census will map every section's raw-backed/zero-fill extents,
unwind-described ranges and chain/handler metadata, compare function starts and
root addresses against saved Ghidra records, and record independent decoding at
bounded rooted samples. Those are candidates and metadata extents, not proof of
all function boundaries, recovered variables or complete semantic call graphs.
Types, indirect targets, vtables, ownership and cold/chained range relationships
remain unresolved unless independently established in this milestone.

All title-derived outputs stay private under `work/private/phase2-013/`; generic
source/tests and redacted report may be committed locally. Stop once this
milestone and its evidence are verified so the user can discuss the result.

The separate fixed census launcher reuses the unchanged reviewed data-inventory
bootstrap: 512 MiB AS, 600/660 CPU seconds, 8 MiB files, 64 FDs and no child
processes/network/target execution. It mounts only explicit hashed modules,
function tables and metadata RO, plus the inspected parser/LLVM adapter source.
Output is private, bounded to 4 MiB shards / 8 MiB files and a sampled 256 MiB
aggregate (not a hard aggregate quota); parent wall is 660 seconds. Sources and
inputs are hashed before/after, and returned artifacts are independently hashed.

Four strict-sandbox tests pass. All fourteen inherited guards pass on the authored
PE64 fixture; its census independently matches three unwind records and seven
analyzed function entries, initialized/zero-fill extents and bounded root decoding.
A writable-metadata omission fails before input processing and returns no census.
No new resource or execution capability is introduced into earlier profiles.

The first rooted-sampling run exposed a diagnostic distinction: the last byte
window at the 256-byte cutoff could truncate a valid instruction and report a
decode error. A focused counterexample fails on that baseline; corrected bounded
lookahead stops before emitting an instruction that crosses the sample limit.
Six strict tests and a repeated authored full census now pass. Both earlier
artifacts and the corrected results are retained, and writable metadata still
fails before processing.

The census exports every declared startup-root candidate and an explicitly
bounded sampled reference graph: direct-relative calls/jumps and syntactically
recognized RIP-relative operands, with known function/unwind/import-slot matches.
It does not resolve arbitrary indirect control flow or establish a full call graph.
