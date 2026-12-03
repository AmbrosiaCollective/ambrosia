# Main executable persistent import

Status: in progress. Scope is successful full main-image import, verification of
the saved program and read-only reopen, then stop. No auto-analysis, source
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
