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

A separate large-file static guard preserves the original guard byte-for-byte
and changes only RLIMIT_FSIZE and its corresponding assertion to256MiB. The
parent admits this bound only for the fixed Ghidra service. All32control checks,
memory/CPU/thread/FD/network/execute/WX restrictions and strict guest/compiler
profiles remain unchanged. Qualification016 passes all18controller/CLI and
11format tests,32guards, both omission controls, native launch, complete authored
PE analysis/compile/differential validation, held queue, resume and project reuse.

The retry uses one reviewed job, a ten-minute campaign bound and a five-minute
Ghidra wall bound within the existing reviewed range. CPU and other limits are
unchanged. Detailed results will be appended after terminal completion. No
runtime replacements, game-frame/menu or broader-decompilation claim is made.
