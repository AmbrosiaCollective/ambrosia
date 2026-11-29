# First bounded real-input campaign

The user authorized launch after DECOMP-002 construction and qualification.
Execution uses a private writable run workspace under the default outer sandbox;
the saved source checkout and original inputs stay read-only to the isolated
tools. No analysis, guest or test execution is escalated.

The first run discovers the reviewed target and holds three unfamiliar
candidates. Ghidra's whole-executable import then fails at the 64 MiB file cap.
Its process exits0, but the required decompiler receipt is absent and the
controller correctly exits1 without compiling or executing recovered code.
The stopped run and its raw evidence are preserved.

A separate large-file static guard initially preserves the original guard byte-for-byte
and changes only RLIMIT_FSIZE and its corresponding assertion to 256 MiB. The
parent admits this bound only for the fixed Ghidra service. All32control checks,
memory/CPU/thread/FD/network/execute/WX restrictions and strict guest/compiler
profiles remain unchanged. Qualification016 passes all18controller/CLI and
11format tests,32guards, both omission controls, native launch, complete authored
PE analysis/compile/differential validation, held queue, resume and project reuse.

The whole-image retry clears that file limit but hits SIGXCPU at183.513s during
import. It peaks at779,104,256 sampled RSS bytes. No recovered code executes.

The pipeline now checks the original executable with both instruction decoders
before decompilation and emits a hash-verified private snapshot of at most64
target bytes at the original virtual address. Ghidra uses a fixed x86-64 Windows
raw-binary loader for that snapshot. The harness independently reopens and hashes
the original executable before calling its reviewed code. Full-image Ghidra
import is unnecessary for this bounded contract. CPU limits are unchanged.
Snapshot byte/size corruption is rejected before writing; raw-loader block
addressing is checked explicitly rather than assuming its program image base.
The existing full-file service path and original guard remain available.

Both stopped whole-image runs and their original logs are retained. No runtime
replacement, game-frame/menu or broader-decompilation claim is made. Terminal
snapshot-path results are recorded below after completion.
