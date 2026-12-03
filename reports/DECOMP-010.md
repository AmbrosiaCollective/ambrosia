# Phase zero: input inventory and frozen startup reference

Complete: phase 0 of [GOAL.md](../GOAL.md), on the `decomp` branch. Stop before
phase 1. This phase performs static inspection and historical-reference
measurement. No game code, new Ghidra import, native build or automatic campaign
runs. Both sibling workers remain untouched.

## Input and dependency accounting

The designated existing tree contains **110 files / 224,056,800,381 bytes**
(208.67 GiB). The accepted scan freshly hashes every byte in 203.493 seconds,
checks file identities before/after reading and checks tree membership and all
saved identities before completion. It exits zero without timeout. Two workspace
master copies add 175,867,511 physical bytes and match their counterparts. Both
scopes together have 112 file records and 110 distinct content hashes.

| Measurement | Result |
| --- | ---: |
| Native AMD64 CPU modules | 17: one executable and sixteen DLLs |
| Nonexecuting PE data catalogs | 1 |
| Opaque asset/system containers | 23 |
| Other data/metadata files | 63 |
| Configuration/metadata files | 5 |
| ZIP archives | 1 |
| Normal / delay-import entries | 1,924 / 0 |
| Import entries with available file providers | 467 |
| Missing exports among those providers | 0 |
| Absent standalone provider names | 86 |
| Export entries / forwarded exports | 2,601 / 0 |
| Nonpadding relocation entries | 606,598 |
| Unwind-described ranges across all modules | 307,842 |
| Entry points / TLS callback roots | 17 / 2 |
| Prior-reviewed constructor tables / non-null entries | 2 / 1,117 |
| Available symbol files / embedded PDB references | 0 / 15 |

Each file has a size, hash and disposition. CPU records include formats,
architectures, normal/delay imports, exports, relocations, entry/TLS, exception/
debug metadata and constructor-coverage dispositions. Constructor annotations
cover the previously reviewed main-image arrays; they are not an exhaustive
constructor census. Unwind entries are not a semantic function count. No CPU or
source-recovery completion percentage follows from these measurements.

The case-insensitive dependency ledger separates existing providers from API
contracts and host/console boundary work. The 86 absent standalone names are
**not 86 missing game binaries to download**. All 467 imports to available
providers find a declared export; that does not establish runtime correctness.
Required behavior still needs recovery or qualified native implementations.
Compiler/runtime DLLs are native compiler/library replacement candidates, not
automatically equivalent source dependencies.

The ledger records 104 DLL-string candidates and two historically failed dynamic
loads. Strings do not prove loading; those failures were tolerated only through
the frozen checkpoint. Computed names and later feature-dependent modules remain
explicitly unknown. The existing master executable override is recorded rather
than silently placing it in the package directory.

The ZIP's sole member is streamed through SHA-256/CRC verification in the strict
sandbox and matches the uncompressed executable. No extraction or execution
occurs. Package configuration/manifest copies match their physical hashes.
There are no supplied PDB files in the designated trees; embedded paths are not
symbols. Scripts/bytecode and possible embedded code inside opaque containers
remain unenumerated, with that limitation recorded. No keys or decryption.

## Source resources

All 53 current preserved public-source packages are checksum-reverified. Exact
revisions, hashes, license metadata and source locations are retained with the
archive catalog unchanged. These filtered references are candidates, not exact
source matches for title DLLs or automatically license-compatible implementations.
The frozen native backend and existing private three-unit recovered core remain
available. No dependency, tool or game package is acquired.

## Frozen reference and measurement contract

Native-runtime reference: `8532f38b86d745537bca47e24d8e9312977ee748`.
All **379 files / 6,442,857 bytes** in the reused private snapshot verify, including
353 compiler inputs, four shared headers, the compiler guard, fifteen fixed
service files and the 4,018,096-byte tested artifact. Compiler/source/artifact
hashes match. The prior license text-representation exception remains explicit.
The other worker's dirty root-object successor is excluded.

Historical execution, not a fresh run in this phase, records:

- Module initialization and executable entry, followed by owned window-class,
  creation and show events.
- Twenty-one guest-thread creation/entry events, twelve source-file opens and
  302 source-read events.
- One real-device creation operation, five queue frontends, five fence operations,
  a placed GPU buffer and two owned image/view allocations.
- Successful first root serialization, then the intentional unsupported root-
  object-creation stop. Guest exit 78 in 1.552 seconds, sampled peak process-tree
  RSS 681,586,688 bytes; no timeout/watchdog/monitor failure.
- All 69 historical guest and 70 fixed-host guards passed. Graphics host exit
  zero; the presentation broker has a terminal receipt. These are historical
  controls, distinct from the new fourteen-check data-inventory profile.

The private scenario pins the input image, module/configuration records, native
artifact, fixed services and exact stop. It specifies fresh disposable state,
private file endpoints, no injected input, bounded guest/host profiles and
comparison rules. Opaque IDs and timings can vary; global log order is not a
complete thread schedule. No fresh display/GPU/reference execution is claimed.

| Milestone | Evidence established |
| --- | --- |
| Pre-frame startup | Shown owned window and graphics resources through the recorded root-creation stop. |
| Rendered interactive game menu | Unverified; needs actual UI pixels, input and state transitions. |
| Gameplay | Unverified; needs its scene/progression/streaming/save-load matrix. |

The historical trace lacks exact file-path/read-range attribution, thread
scheduling, pixel-color measurement, input responsiveness and clean-shutdown
proof. These are named observability gaps for later equivalence checks. The
baseline does not establish proximity to the first frame. Native recovery must
reproduce justified state/ownership; neither a synthetic window nor copying a
diagnostic stop establishes source-only game startup.

## Qualification and preserved failures

The separate inventory launcher retains original strict isolation and changes
only CPU/wall budgets for the measured large read-only hashes. Fourteen guards
and its final authored scan pass; a writable-source omission rejects before
scanner entry. The unchanged strict helper runs **17 input/parser and 6 reference
admission tests**, all passing. Controls cover malformed metadata, virtual-data
exports, nested/dotted names, symlinks, wrong stops, reordered milestones,
timeouts, failed isolation and changed snapshot members. See
[profile details](../docs/phase0-inventory.md).

Three real failed attempts remain: initial rejection of a directoryless data
catalog, an export incorrectly required to be file-backed, and tree comparison
using inconsistent path orderings. Each has an explicit correction/control.
A stat-only hash-cache experiment failed a rapid same-size rewrite control and
was removed. Failed runs were never accepted; the final scan uses fresh hashes.

## Evidence, reproduction and limits

Target manifests, addresses, bytes and raw diagnostics remain ignored under
`work/private/phase0-010/`. Main records are `input-manifest.json`,
`inventory-summary.json`, `dependency-ledger.json`, `source-catalog.json`,
`reference-contract-final.json` and final acceptance/integrity receipts. Frozen
scenarios, tools, historical traces and every run's stdout/stderr/terminal receipt
remain private. The earlier `startup-004/reference` is reused without duplication.

Reproduce using the recorded run arguments and pinned reviewed inputs. The main
scan uses `tools/run_input_inventory_isolated.py` with the designated read-only
input root, frozen tool/annotation directory, a fresh evidence label and entry
`/review/phase0_inventory.py scan /src`. Parser and reference checks use the
unchanged enclosing `scripts/run_isolated.py`. No analysis/test execution escalates.

Downloaded and copied game bytes: zero. No new native artifacts, publication,
remote mutation or historical archive removal. The private receipt records disk
use, source/tool identities and repeated attempts separately from the accepted
224,056,800,381-byte fresh scan. Content identities freeze the inputs; this is
not an atomic filesystem snapshot against arbitrary host writers or a search of
unrelated filesystems. Scope is the designated input tree and workspace copies.

## Phase-zero acceptance

Passed: designated inputs have hashes and dispositions; all available CPU modules
have bounded metadata/dependency records; absent providers/symbols and uncertain
embedded/dynamic content are listed; the reference revision/artifact/evidence
and repeatable scenario are frozen; startup/menu/gameplay evidence is separated.
Reference observability limits remain explicit.

Phase 1 has not started. Its next work is qualified persistent whole-module
analysis on authored fixtures, then available real modules. The old automatic
small-function campaign stays parked. This phase claims no new function recovery
or source-only integrated game execution.
