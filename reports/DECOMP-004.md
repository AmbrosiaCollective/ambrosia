# Startup reference and dependency analysis

The recovery goal now has a private pinned reference from native runtime
revision 8532f38b86d745537bca47e24d8e9312977ee748. It preserves 353 native files,
four shared headers, the compiler guard, 15 fixed service files, the tested ELF
and historical receipts: 379 files totaling 6,442,857 bytes, plus the manifest.
Every saved source/artifact hash matches the successful compiler record. One
license file's Git text representation differs; the exact current file matches
the recorded compiler input and is preserved explicitly. The initial mismatch
is recorded rather than treating Git bytes as identical build inputs.

Historical native execution opens the owned window, creates graphics resources
and serializes its first root signature, then stops at root-object creation.
The newer root-object work remains in the other worker's dirty checkout and was
not adopted, edited, rebuilt or executed. This pins a known reference boundary;
it does not prove how much initialization remains before the first frame.
No fresh game startup was performed for this task.

The reusable static frontend reads AMD64 PE entry/TLS roots and named import
slots. It explores bounded direct calls, tails and conditional branches, records
RIP-relative data references and retains unresolved indirect edges. LLVM and
Capstone independently check instruction lengths. Unwind metadata bounds known
ranges; unwindless roots receive an exploratory 256-byte window. Callbacks
through tables, exception paths, delayed imports and other binaries need more
work. A static edge is not proof of execution or recovered source.

Fourteen authored graph/import/TLS/budget/decoder rejection tests and the eleven
existing PE/LLVM tests pass in the unchanged strict sandbox. Cases independently
assert direct target/import identities, branch joins, tail behavior, overlapping
instruction boundaries, TLS executable access, corrupt imports, pending queues
and decoder disagreement. All eleven isolation checks precede each entry.
No guest/test execution is elevated and no profile limits are changed.

Actual read-only analysis completes in 1.010 seconds, exit 0, with 272,244,736
bytes sampled peak process-tree RSS. It records three roots, 128 analyzed nodes
and 3,492 independently length-checked instructions. There are 287 direct edges,
73 named-import edges, 11 unresolved register-indirect edges and four unresolved
memory-indirect edges. Forty nodes remain pending at the 128-node limit. Eight
decode stops, eighteen unsupported-control stops and one range boundary remain
explicit. No complete graph or dynamic startup coverage is claimed. Original
input and reviewed source hashes match before/after; no game code executes.

Available filesystem space was approximately 118 GiB before work. Reference
preflight caps its copy at 64 MiB and reserves 16 GiB headroom. Existing game
inputs and the 1.8 GiB installed toolkit are reused without copying. No full
Ghidra import, new dependency or package download is performed. Graph output is
capped at 7 MiB per batch. Private source/graph/receipt copies and historical
evidence stay in ignored work.

Current public coordination has two open dependency/CI updates and one closed
maintenance PR. All paginated PR comments, submitted reviews and inline threads
are empty. Bodies/heads and issue records show no overlapping startup recovery
work. New local contribution: pinned reference, portable source architecture
and bounded dependency frontend. No public claim, publication or remote mutation.
Sources: [PR list](https://github.com/AmbrosiaCollective/ambrosia/pulls) and
[issue list](https://github.com/AmbrosiaCollective/ambrosia/issues).
An unsupported collector flag failed; its receipt is retained and acquisition
was repeated with supported paginated arguments.

The old bounded-leaf pipeline remains parked. Its readiness digest is invalid
after source changes and must not authorize a new campaign. Shader work,
complete dependencies, recovered startup integration and a native source-only
window remain unfinished. Further work follows pending/indirect dependencies
and recovers connected startup behavior with direct native host boundaries.

## Connected branching recovery

The dependency pass identifies a small indirectly sourced byte-copy loop six
direct-call edges from the executable entry point. The helper has no own unwind
record. The initial admission preflight rejected an incorrect unwind-range
assumption before any original instructions ran. The corrected private contract
anchors the full input fingerprint, next metadata boundary, exact 59-byte
instruction sequence and every internal branch target. LLVM and Capstone check
the complete sequence independently; calls, external branches and RIP-relative
memory dependencies are excluded. This is a manually reviewed decompilation;
no broader Ghidra flow domain or isolation capability was enabled.

Readable C++ implements the byte loop, reloads its source pointer and preserves
sequential overlapping-memory behavior, termination and destination return.
Its platform-independent implementation calls no original code. A separate
test-only Microsoft ABI bridge calls the original for comparisons. The original
compiler profile builds the two private units; all nine guard checks pass,
source/artifact hashes gate execution and compiled output never executes inside
the compiler service. Native execution uses the unchanged strict guest profile
and a private code page transitioned from RW to RX, never simultaneous WX.

All 32,932 original/C++/independent-memory-model comparisons pass. Coverage
includes 14,576 potentially overlapping-range cases, 32 null-source cases,
four capacity-one cases with an inaccessible null pointer cell and 128 bounded
disjoint zero-capacity cases. A deliberately wrong capacity implementation
differs in 19,344 executed cases. Complete buffers and destination return
pointers are checked. Static admission takes 0.961 seconds; differential
execution takes 1.163 seconds with 265,289,728 bytes sampled peak RSS. Both exit
0 without timeout/watchdog failure. Full input and compiled source hashes match
afterward. No full game startup, graphics work or host display access occurs.

The original name/type and dynamic startup use remain unconfirmed. Source-cell
aliasing, concurrency, MMIO, invalid-pointer fault order and all-input
equivalence are outside this corpus. This is a second recovered helper, not a
recovered startup subsystem or source-only window. Its original bytes, target,
C++ source, compiler artifact and raw diagnostics remain private and outside
Git. Only Linux x86-64/GCC execution is verified; other native targets need tests.
