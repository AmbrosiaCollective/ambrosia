# Main executable persistent import

Status: complete. The full main image imported successfully and its saved
program passed independent read-only reopen and verification. Work stopped at
that boundary. No auto-analysis, source
recovery, game execution or phase-two inventory is requested. Work stays local
on `decomp`; the existing sealed phase-one project and sibling workers remain
untouched.

The preceding import reached 900.37 sampled CPU seconds and a 239,943,680-byte
working file without completing. The separate import-only profile raises CPU
to 3,600/3,660 seconds and parent wall to at most 5,400 seconds. It reuses the
reviewed 1 GiB database-file bound: the unfinished prior cache had only about
27 MiB remaining under the smaller file limit. This avoids replacing the CPU
blocker with the narrow remaining file headroom. Inputs remain capped at 256 MiB
and inventory exports at 64 MiB/one million rows.

All other controls and bounds remain: fixed source/tool/input hashes and RO
mounts, namespace isolation, hidden home/credentials/GPU, network denial, exact
executable descriptors, kernel W+X denial, interpreted JVM, 64 GiB AS, 8 GiB data /
sampled RSS, 2 GiB Java heap, 64 tasks, 512 FDs, 32 GiB sampled state storage and
16 GiB free-space floor. No hard RSS cap or filesystem quota is claimed. The
new guard admits self-check, import and read-only inspection only; auto-analysis
is rejected by both parent and guard. All earlier guards remain unchanged.

Before real use, validate all 41 guards, writable-request/source omissions and an
authored full-PE import/reopen with original-byte and initialized-data checks.
Use fresh state because the controller source identity changes. Re-import the
sixteen dependencies without auto-analysis, then import the complete main image
and independently reopen its saved database. Do not truncate sections, discard
exception tables or substitute snapshot success for the requested import.

Private receipts, input identities, Ghidra projects and diagnostics live under
`work/private/main-import-012/`. Exact source/tool settings, save receipts, output
hashes and original-file identity must verify before reporting success.

The seventeen strict-sandbox model checks pass. The new profile passes all 41
fail-closed guards; writable-script and writable-request omissions fail before
Java and never activate a checkpoint. The authored executable/DLL then import
and reopen with their original bytes and initialized global/pointer checks intact.
No auto-analysis or PE execution occurred. Real input import is now qualified.


## Verified result

The full 120,181,760-byte main executable imports and saves successfully, then
reopens read-only with the same 298,743 loader-created function records. These
are Ghidra function entries, not analyzed bodies, recovered C++ functions or a
complete semantic census. Auto-analysis remained disabled; the listing has zero
decoded instructions at this import-only boundary.

The fresh shared project contains all seventeen modules. The final data-only
audit verifies the main input's frozen phase-zero hash/base/section identities,
all retained original file bytes, eleven mapped memory blocks, every available
imported-provider link, actual settings hash, function/bookmark listing counts,
all exported artifact hashes and all fifty-eight files in the active saved tree.
Both stages exit zero with complete matching script receipts and all 41 guards;
the main import has its exact successful save receipt. No analysis/unclassified
ERROR remains in the import ledger; the known offline CA fallback is retained.

Main import measured 1,356.168 seconds wall (about 22 minutes 36 seconds),
1,363.04 sampled process-tree CPU seconds and 820,563,968 bytes sampled peak RSS
on Linux x86-64. This resolves the prior 900-second CPU import failure without
truncating inputs, omitting exception tables or changing the PE loader. The
reviewed expanded file bound provided headroom while prior guards remained intact.

The active private generation is
`work/private/main-import-012/native-state/generations/main-reopen/`, with project
`projects/Recovery.gpr`. Its sibling `current.json`, `verified-import.json`, stage
requests/core identities, service logs and artifact manifests identify exact
inputs, settings and saved files. The earlier sealed phase-one project and its
historical incomplete-main disposition remain unchanged as evidence.

The requested import-and-stop boundary is satisfied. No main auto-analysis,
comprehensive inventory, decompilation, executable recovery or game execution
followed. Existing campaign holds, sibling checkouts and publication policy remain
unchanged. The next work requires a separate user instruction.
