# First bounded real-input campaign

The user authorized launch after DECOMP-002 construction and qualification.
Execution uses a private writable run workspace under the default outer sandbox;
the saved source checkout and original inputs stay read-only to the isolated
tools. No analysis, guest or test execution is escalated.

The first run discovers the reviewed target and holds three unfamiliar
candidates. Ghidra's whole-executable import then fails at the 64 MiB file cap.
Its process exits 0, but the required decompiler receipt is absent and the
controller correctly exits 1 without compiling or executing recovered code.
The stopped run and its raw evidence are preserved.

A separate large-file static guard initially preserves the original guard byte-for-byte
and changes only RLIMIT_FSIZE and its corresponding assertion to 256 MiB. The
parent admits this bound only for the fixed Ghidra service. All 32 control checks,
memory/CPU/thread/FD/network/execute/WX restrictions and strict guest/compiler
profiles remain unchanged. Qualification016 passes all 18 controller/CLI and
11 format tests, 32 guards, both omission controls, native launch, complete authored
PE analysis/compile/differential validation, held queue, resume and project reuse.

The whole-image retry clears that file limit but hits SIGXCPU at 183.513s during
import. It peaks at 779,104,256 sampled RSS bytes. No recovered code executes.

The pipeline now checks the original executable with both instruction decoders
before decompilation and emits a hash-verified private snapshot of at most 64
target bytes at the original virtual address. Ghidra uses a fixed x86-64 Windows
raw-binary loader for that snapshot. The harness independently reopens and hashes
the original executable before calling its reviewed code. Full-image Ghidra
import is unnecessary for this bounded contract. CPU limits are unchanged.
Snapshot byte/size corruption is rejected before writing; raw-loader block
addressing is checked explicitly rather than assuming its program image base.
The existing full-file service path and original guard remain available.

Both stopped whole-image runs and their original logs are retained. No runtime
replacement, game-frame/menu or broader-decompilation claim is made.

## Completed real-input run

Qualification018 passes 20 controller/snapshot/CLI tests, 11 decoder/format
tests and all 32 Ghidra guards, plus the complete authored pipeline, omission
controls, held queue, resume and cached-project reuse.

The reviewed original routine then completes the full automated chain:

- Original-image/LLVM/Capstone admission: 1.491s, exit 0.
- Ghidra on the exact 38-byte snapshot at its original address: 45.987s, exit 0.
  Its receipt confirms completed decompilation and no WX mappings. No original
  instructions execute during this static stage.
- Reviewed C++/ABI bridge compilation: 0.255s, exit 0, source/ELF gates pass.
- Native original-versus-recovered harness: 1.469s, exit 0. All 25,350 memory
  comparisons match; the wrong-width control differs in 14,582 cases. Coverage
  includes 18,228 overlapping, 390 identical-pointer and 6,732 disjoint cases.

The bounded campaign completes in 50.798s with one validated case and three
held candidates. Peak sampled harness RSS is 324,460,544 bytes. No watchdog or
timeout fires in the successful run. This revalidates DECOMP-001's recovery
through the autonomous path; it is not three additional recovered functions or
an all-input equivalence proof. Snapshot references provide no whole-image
caller coverage.

The foreground controller exits 0 after reaching the review queue. No daemon,
timer, full game boot or runtime installation is started. The source checkout
retains its default launch holds; only the explicit private runtime copies were
armed for these bounded runs. Detailed run indexes, exact commands, current
readiness, pseudocode, snapshots and failed/successful evidence remain private.
