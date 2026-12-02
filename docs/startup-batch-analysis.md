# Private startup batch analysis

This separate manual path amortizes Ghidra startup across up to 32 selected
function bodies. The original automatic campaign remains parked. Analysis output
is provisional evidence for human recovery and differential testing. Ghidra can
infer incorrect prototypes and omit apparently unused effects without whole-
program context; its C output is never installed as a native implementation.

`tools/prepare_startup_batch.py` runs in the original strict sandbox, with one
read-only executable and a bounded private request. The existing graph adapter
checks instruction lengths with Capstone and LLVM. It records external edges,
unresolved calls and data references explicitly. Unsupported/incomplete bodies
are held. Explicit INT3/UD2 terminal traps are admitted for static fatal paths;
other unsupported control instructions remain held. The selected bytes are packed without alteration; no original file
gaps, data sections or supporting binaries are copied.

The bounded ASCII plan records the snapshot hash, each original virtual address,
packed offset, extent/hash and independently decoded instruction extents/kinds.
Limits are 32 bodies, 4 KiB/body, 64 KiB total bytes, 8192 instructions and a
256 KiB plan. Admission rejects overlaps, duplicate entries, unsafe integers,
unknown flow, missing entries, incomplete byte coverage and changed hashes.
Function extents may contain unreachable padding; only listed reachable
instructions enter Ghidra function bodies. These are static bounds, not dynamic
startup coverage or a complete dependency inventory.

`autonomy/ghidra_batch.py` invokes only the fixed `StartupBatch.java` script through
the separate `ghidra_batch_guard.py`. All 32 historical large-import guards and
resource limits remain; six bound/hash/read-only checks cover the two input
files. The input directory is immutable. The Java script independently checks
hashes and bounds before mapping each body at its original address in Ghidra's
program model, then compares Ghidra instruction extents and flow kinds with the
plan. Disassembly is restricted to individual admitted ranges, with flow
following disabled. Decompilation is capped at ten seconds/target and 64 KiB per
source, 2 MiB total. A final receipt exists only after every target completes.

The service never executes imported CPU code. It retains the interpreter-only
JVM, fixed W^X adapter, immutable execution descriptors, network denial, hidden
home/credentials/game directory/GPU, 64 GiB AS, 8 GiB data, 180/190 CPU seconds,
32 tasks, 512 FDs and 256 MiB single-file limits. Parent checks retain an 8 GiB
sampled RSS watchdog (not a hard RSS cap), 240-second command wall and 16 MiB
combined logs. The workspace needs 16 GiB free before an invocation. Snapshots,
plans, caches and outputs stay under ignored private storage; no toolkit or game
package duplication is required. Compiler and guest profiles are unchanged.

Cached projects are reused only with identical snapshot, plan, script, guard and
interpreter-adapter hashes after a complete success receipt. Cached functions
and blocks are explicitly rebuilt from the same checked inputs. Failed imports
remain evidence and cannot be resumed through an unverified project identity.

`tools/qualify_startup_batch.py` constructs an authored PE with three disjoint
functions containing a direct call, conditional branch and explicit terminal trap. It runs plan tests,
both decoders, all guards, writable-script/plan omissions, import and reuse, then
Ghidra boundary/flow disagreement controls. The controls must produce no recovered
source and no completion receipt. Exact source pins gate qualification and are
checked again before any real-input batch.

Missing data, imports, exception metadata, callbacks and other unselected bodies
are not invented. Every real batch must retain original-image provenance and the
static graph separately. Recover readable native source with explicit ownership
and types, and validate behavior before integration. A decompiler receipt does
not establish runtime equivalence or advance the visible-window milestone.
