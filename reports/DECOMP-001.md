# First bounded CPU recovery

2026-11-28. Local Linux x86-64, CPython 3.12, installed LLVM18 and GCC.

## Result

Started a separate local decompilation project and recovered one call-free CPU
routine into readable C++. Its provisional behavior is a snapshot-based swap
of two ordinary 32-byte memory blocks. Its original name, source type, owning
subsystem and role in startup have not been established.

The original leaf and compiled recovery agree in **25,350** memory comparisons:
18,228 partially overlapping, 390 identical-pointer and 6,732 nonoverlapping
cases. The corpus includes all pairs of offsets 0..64 in a bounded buffer over
six deterministic byte patterns, with surrounding memory checked for changes.
The deliberately incorrect 31-byte implementation differs in 14,582 cases.

This is actual original-machine-code versus compiled-C++ evidence, not just
two source models agreeing. Only the reviewed leaf executes; no full title boot,
loader, imports, GPU, display or online services are involved.

## Analysis and validation

- Read-only fingerprinted PE32+ input: 120,181,760 bytes, matching the workspace's
  previously recorded executable identity. No executable/package downloads.
- Parsed 299,257 unwind-described ranges across ten sections. These are **not**
  an exhaustive or deduplicated count of semantic functions. Inlined code and
  leaf functions without unwind records are omitted.
- Bounded scan inspects 8,192 short ranges and finds four call/branch-free
  return-terminated candidates. Candidate selection is address-order biased;
  a range ending in `ret` alone does not establish its ABI or independence.
- Eleven synthetic format/decoder tests cover valid metadata, truncated files,
  directory size, non-executable ranges, virtual-only tails, overlapping
  sections, duplicate records, invalid reads and fail-closed decode behavior.
- The compiler receives only the two reviewed C++ files. It reuses the original
  trusted compiler namespace, seccomp network denial and resource limits:
  2 GiB address space, 45/50 CPU seconds, 64 MiB scratch-file cap, 128 FDs,
  60-second command wall, read-only sources and hidden home/credentials/game/GPU.
  Only a bounded ELF shared object is returned, never executed by the compiler.
- Nine compiler guard checks pass. A writable-source omission fails at the
  read-only guard before compilation. The initial guard rejected the environment
  because bubblewrap sets PWD; the correction requires exactly `/work` and retains
  the environment-key allowlist. Failed evidence is preserved.
- Runtime comparisons use the unchanged original strict profile: eleven
  fail-closed checks, 512 MiB address space, 40/45 CPU seconds, 8 MiB files,
  64 FDs, network/exec/process denial and read-only inputs. Source/ELF/input hashes
  gate entry. One private 4 KiB code page changes from RW to RX; its final
  permissions are checked. No simultaneous writable/executable mapping is used.

Exact commands, tool fingerprints, source hashes, target identity and raw logs
remain under ignored private evidence. No game bytes, exact addresses,
disassembly, private recovered source or compiled output are committed.
No source/dependency downloads were needed; the read-only public coordination
responses total 24,545 bytes. The final static scan took 1.367 seconds and the
final differential run took 1.517 seconds, with no timeout or isolation failure.

## Coordination and boundaries

The current public repository has one closed maintenance PR and its corresponding
issue. Read all paginated PR/issue bodies, comments, submitted reviews and inline
discussions: no decompilation implementation or claim overlaps this work. Sources:
[PR 1](https://github.com/AmbrosiaCollective/ambrosia/pull/1) and
[issue listing](https://github.com/AmbrosiaCollective/ambrosia/issues).
No linked competing work was identified. No public claim or remote mutation was
made. Native-menu work was observed at local revision `8532f38` with Task189
root-object changes in progress; none of those inputs were edited or rebuilt.

## Limits and next step

Memory effects agree on this corpus. Register return semantics, fault ordering,
volatile/MMIO memory, concurrent access and all-input equivalence are not proven.
The inferred `void` C++ signature describes the tested effects, not recovered
debug information. This function is not installed as a runtime replacement and
does not advance the verified game-menu boundary.

Next: identify callsites and typed use of this routine, then select a bounded
arithmetic or state-management function with useful runtime relevance. Preserve
private provenance and original-versus-recovered negative controls for each
candidate. Whole-game decompilation remains open work.
