# Closed C-initializer recovery

Based on local bb82355. Static inspection follows the three C-initializer targets
through two dependency levels: thirty nodes and 297 instructions in 0.961s,
with 265,441,280 bytes sampled peak RSS. The first initializer reaches runtime
configuration and exit-table helpers; the third reaches synchronization setup.
The second is a closed chain updating two option words. Other workers and the
pinned translation-runtime reference remain unchanged.

## Complete chain and native ownership

The chain contains an initializer wrapper, a two-word update and two address
getters. Its four functions total 59 code bytes. Two have exact unwind ranges;
the two small address getters have no own unwind entry. Full input identity,
exact bytes/instructions, independent decoder lengths, call closure, word
alignment and data identities gate execution. All original calls resolve within
the admitted four functions. There are no imports, instrumentation dependencies
or byte patches in the original chain.

The canonical native C++ component updates two caller-owned uint64 fields,
preserves existing bits and returns success. It requires no original global
address, getter, loader or original calling convention. Precise downstream
consumers are not yet fully identified; names remain behavioral/provisional.
The native caller still needs to bind the fields into the real startup state.

Preserving original relative addresses requires a 179,904,512-byte private
anonymous virtual reservation. Measured pre-reservation VmSize is 221,089,792
bytes, leaving adequate headroom under the unchanged 512 MiB AS limit. The
harness also requires a 16 MiB margin before mapping. This is transient virtual
space, not disk use or a resident-memory claim. Only admitted code pages change
from RW to private RX; controlled data stays RW/nonexecuting. The original
strict eleven checks, network/process restrictions, resources and default outer
sandbox remain. No guest/test execution is elevated.

After an isolated compiler build and writable-source omission control, 400
input pairs pass synthetic tests. Original comparisons then pass 800 checks:
each input pair is initialized twice to test preservation and idempotence.
They check high bits, sentinel neighbors, complete word values and success
return. The destructive-assignment control differs on 394 input pairs. Original
comparison takes 0.910s with 267,034,624 bytes sampled peak RSS. Input, source and
artifact hashes match afterward. No timeout/watchdog fires and no full game runs.
These are ordinary aligned-word checks, not concurrency, MMIO, invalid-pointer,
exception or all-input equivalence proof.

This closes one of the three measured non-null C-initializer targets at component
level. It does not complete C initialization, recover all option consumers or
establish live startup integration. C++ initializer/game-entry work remains.

## Canonical multi-unit library

The private source tree now includes CRT orchestration and the recovered option
initializer. Its exact option header/body are flattened into the qualified probe;
negative mutations and the original ABI bridge remain outside production source.
The previous canonical tree and tools/build_core.py are preserved unchanged and
still match the prior build's hashes.

A separate tools/build_components.py admits at most sixteen explicitly listed
translation units, covering each source exactly once. Paths reject traversal,
commands and unexpected characters. The pinned manifest must account for every
input, and CMake must equal the generated fixed library-only recipe. Existing
32-file/1MiB-per-file/4MiB source and 1MiB returned-archive bounds remain. Original
compiler namespace/filter, hidden home/credentials/game/GPU, network denial,
2GiB AS,45/50 CPU,64MiB files,128FD and60s/command remain unchanged. CMake uses
static try-compiles and a serial build; no output/runtime/test is invoked.

Sixteen guards run immediately before every command in its own namespace,
including source/scratch inode-alias checks. Every C++ unit receives a syntax-only
check before configure/build. The two-unit library build passes five stages and
returns a 4,652-byte archive. Inputs, tools and artifact hashes verify. A
metadata-only rebuild produces the same archive hash. No archive is executed.

Writable-source omission fails before syntax. Six additional controls reject
traversal, command-bearing unit names, duplicates, omitted sources, appended
CMake commands and a syntax error in the second unit. Preflight controls create
no build output; the later-unit error stops configure/build and returns no
artifact. Old compiler helpers and all guest profiles remain unchanged.

Current paginated coordination bodies/heads match DECOMP-006. All comments,
submitted reviews and inline threads remain empty; no overlapping recovery or
remote mutation. Sources: [PRs](https://github.com/AmbrosiaCollective/ambrosia/pulls)
and [issues](https://github.com/AmbrosiaCollective/ambrosia/issues).
No package/toolkit copies or dependency downloads. All original bytes, addresses,
recovered source, archives and diagnostics remain ignored/private. Only Linux
x86-64/GCC is verified; other hosts, final linking and source-only boot remain
open. The full goal is not complete.
