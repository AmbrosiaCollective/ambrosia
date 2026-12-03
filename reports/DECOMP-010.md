# Phase zero: input inventory and frozen startup reference

Status: in progress. Active goal is phase 0 of [GOAL.md](../GOAL.md), stopping
before phase 1. Work is on the `decomp` branch; the sibling workers are untouched.

The existing intended input tree contains 110 files / 224,056,800,381 bytes.
The scanner streams hashes and records module/data/archive dispositions without
copying the tree, extracting packages or executing target code. The local
workspace executable/archive copies are a separate cross-check. Private output
is retained under ignored `work/private/phase0-010/`.

The separate inventory-only launcher retains the original strict isolation and
changes only CPU/wall budgets for these large read-only hashes. Fourteen guards
and an authored profile scan pass. A private writable-source omission rejects
before scanner entry. Fourteen metadata/hash/archive/symlink tests pass under
the unchanged strict helper. See [profile details](../docs/phase0-inventory.md).

The first real scan stopped at a directoryless PE catalog. The original reader
expects function-bearing images; this is a data container with zero directories
and no executable entry. A separate bounded data-only path now validates that
case and refuses to downgrade a directoryless executable to data. The original
PE reader and older profiles are unchanged; the failed scan is preserved. The
qualified second scan is running. This is input metadata inspection, not a
whole-program function inventory or Ghidra analysis.

The earlier private reference already preserves native-runtime revision
`8532f38b86d745537bca47e24d8e9312977ee748`, the successful compiler inputs and
tested artifact. It will be reverified with the actual historical traces and
host/guest receipts. The dirty successor in the other worker is excluded.
Historical evidence and any new execution will be reported separately.

Remaining phase-zero work: finish hashes and dependency/symbol/source dispositions,
verify the reference and characterize measured initialization, files, threads,
window/input, graphics ownership and stopping condition. The acceptance contract
will distinguish pre-frame startup, actual rendered menu and gameplay. No claim
of being one frame away follows from a window alone.

No downloads, publication, remote mutation, full import or new game execution.
