# Persistent whole-program analysis foundation

Status: in progress on `decomp`. The user activated phase one of
[GOAL.md](../GOAL.md) using the completed phase-zero input/dependency inventory.
The scope ends before phase two. Historical small-snapshot analysis and native
runtime workers remain untouched.

First work: qualify an authored PE64/C++ executable and dependency DLL using
installed Clang/GNU ld, then prepare a separate persistent Ghidra service with
explicit import, analysis, reopen and interrupted-pass receipts. See
[the design and resource bounds](../docs/persistent-analysis.md).

No fixture, recovered CPU code or game executable is run. No new dependencies,
remote mutation, publication or old autonomous campaign launch is authorized by
this task's implementation choices.

## Authored fixture foundation

Installed Clang 18 and GNU ld's PE backend build the executable and dependency
DLL without SDK downloads. The separate compiler-only helper retains original
compiler isolation/resources; all eleven guards and syntax/compile/link stages
pass. A writable-source omission fails before compilation, returning no artifact.
Independent strict-sandbox PE/LLVM inspection verifies initialized global data
and pointer identity, the DLL import, an indirect virtual call, TLS callback,
dynamic constructor and compiler-emitted exception-handler/cleanup metadata.
The linked personality symbol is deliberately inert; no executable runs and no
Windows exception-runtime behavior is claimed.

The separate whole-module service passes all 41 guards. Writable-script and
writable-request omissions stop before Java. Nine synthetic controller/model
checks pass, including content changes despite preserved timestamps and refusal
to activate a generation after zero exit without a script receipt. These are
foundation checks, not completed Ghidra or game analysis. Fixture persistence
qualification is now underway.
