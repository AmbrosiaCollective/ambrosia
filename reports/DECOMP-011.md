# Persistent whole-program analysis qualification

Phase-one qualification is complete on `decomp`, using phase-zero acceptance at
`d14b259`. This uses the goal's explicit allowance for precisely recorded incomplete
analysis. It does **not** establish complete whole-game analysis or source recovery.
Phase two has not started.

| Scope | Verified result |
| --- | --- |
| Authored PE64/C++ executable and DLL | Persistent import, typed analysis, reopen, timeout saving and interrupted-run recovery |
| 16 available native DLLs | Full original-file context, mapping and data retained; import, two bounded analysis passes and final read-only reopen verified |
| Main executable | Import incomplete at the 900-second CPU limit; no saved main program, reopen or resumed analysis claimed |
| Saved dependency databases | 10,432 current Ghidra function records; not recovered-source functions or a semantic census |
| Final analysis dispositions | 12 program timeout flags; four other programs unqualified under the conservative batch-error policy; zero completed-pass qualifications |

No game or fixture PE code ran. The historical automatic campaign remains parked;
no timer, publication or remote mutation was created. Sibling runtime/build workers,
pristine sources and historical receipts remain untouched.

## Service and evidence contract

The separate `tools/run_persistent_analysis.py` service imports complete explicit
modules into one persistent Ghidra project. It retains original file bytes,
section mapping, initialized and zero-fill data, symbols/types and external-program
links. Every available imported provider link is checked against a saved program.
Missing platform providers and symbols retain their phase-zero dispositions.

Each mutable pass copies a hash-verified saved generation. Read-only inputs,
pinned source/tool identities, successful terminal execution, complete script
receipts and a save receipt for **each exact requested program** precede activation
of the new checkpoint. Required Boolean flags and the complete result are checked
before activation. Failed/interrupted generations remain private evidence.

Receipts contain actual sorted analysis settings and hashes, original-file
identities, every memory block, complete bounded listings of current functions and
bookmarks, listing counts, timeout flags and error ledgers. The independent final
audit checks export hashes, settings hashes, mapped section ranges, inventory row
counts, known provider links and all 133 files in the active saved tree.
A process exit of zero alone cannot qualify a pass. Semantic coverage and recovery
remain explicitly unproven.

Repeated passes requeue Ghidra analysis over retained program state. They do not
serialize its scheduler queue. Its timer is cooperative; the separate process CPU
and parent wall controls also bound post-script work. Native qualification uses
four-program batches: 60-second first passes and 30-second resumed passes, with
600-second parent walls, followed by independent read-only reopening.

## Isolation and measured resources

Platform: Linux x86-64. Tools: installed Ghidra 12.2, JDK 25.0.5.1+2 in interpreted
mode, Clang 18, GNU ld and LLVM inspection. Exact input/source/tool/binary/settings
identities and argv are private. No dependency download or game-package acquisition
was needed.

The separate profile retains namespace isolation, read-only source/input mounts,
hidden home/credentials/GPU data, cleared environment, network denial, fixed
executable descriptors/allowlisting and kernel W+X denial. All 41 guards pass.
Writable-script/request omissions fail before Java, including the larger-file
variant. Earlier reviewed profiles are unchanged.

Bounds: 64 GiB AS, 8 GiB data, sampled 8 GiB RSS watchdog, 2 GiB Java heap,
64 namespace tasks, 512 FDs, 900/960 CPU seconds per process, at most 1,200 seconds
parent wall, and normally 256 MiB per file. A measured Function ID worker failure
at 32 tasks justified the separate 64-task bound. The 1 GiB file variant passes its
authored guard/omission checks but was not needed for these real-input results.
Each inventory export remains capped at 64 MiB and one million function rows.
State has a sampled 32 GiB storage watchdog and 16 GiB free-space floor.
RSS sampling and storage monitoring are not hard RSS/filesystem quotas.

| Measurement | Wall | Sampled process-tree CPU | Sampled peak RSS |
| --- | ---: | ---: | ---: |
| Representative DLL import | 47.473 s | 48.11 s | 331,300,864 bytes |
| Initial remaining-15 DLL import | 202.735 s | 205.74 s | 289,755,136 bytes |
| Main incomplete import | 897.347 s | 900.37 s | 819,372,032 bytes |

Across retained qualification/retry/negative-control receipts, the largest sampled
RSS is 2,027,892,736 bytes. Private phase-one evidence occupies about 2.5 GiB;
about 113 GiB remained free at measurement. Seventy-nine service receipts contain
5,527.59 seconds of recorded descendant CPU samples; seven early receipts lack
that sampler and are unknown, not zero. Sampling can miss brief processes/final
ticks. These totals include deliberate negative controls and repeated qualification,
not only successful native-module work.

## Authored qualification and review fixes

The compiler-only fixture helper passes eleven guards, both syntax checks, COFF
compilation and PE linking. A writable-source omission returns no artifact.
Independent strict-sandbox PE/LLVM inspection verifies global values and pointer
initializers, virtual/indirect calls, a cross-DLL import, TLS callbacks, dynamic
construction and compiler-emitted exception/cleanup metadata. The linked exception
personality is intentionally inert: this qualifies static analysis, not Windows
exception-runtime behavior.

The final parent, `647f3cf`, passes fourteen focused strict-sandbox tests and a fresh
live import/analysis/typed-analysis/reopen cycle. The fixture retains seven engine
and three support functions, including the independently specified dispatch
signature and saved provider link. A one-second pass exports nine function records
with both timeout flags set and saves a checkpoint; longer analysis and read-only
reopen verify ten functions and retained data.

Live missing-function, changed-data and incorrect-signature controls produce their
intended script errors despite Ghidra returning zero; the active checkpoint stays
unchanged. Deliberate SIGKILL before receipt/save likewise preserves the prior
checkpoint, and subsequent analysis/reopen succeeds. Changed cache content with
preserved timestamps and an older controller identity are rejected before Java.
The unchanged guest-side controls retain exact source identities; the final
parent's positive integration, timeout and stale-state checks use fresh state.

Review also reproduced two parent-verification bugs with synthetic counterexamples:
saves for unrelated programs could mask a missing requested save, and a missing
timeout flag could advance state before a later error. Exact per-program save
checks and validation/result construction before activation fix both. The baseline
failures and corrected tests are retained. Actual earlier live batches contained
the requested saves and complete flags; no observed game-input checkpoint was
accepted with either malformed condition.

## Main and remaining-analysis dispositions

The main import terminates with return code 152, consistent with SIGXCPU at the
900-second soft limit (960-second hard limit). Its largest working file is
239,943,680 bytes, below 256 MiB; increasing only the file bound would not address
that measured CPU failure. No complete script receipt or saved main program exists.
Latest-parent requests to reopen/analyze that unavailable program reject before
Java without changing the active checkpoint.

The historical main attempt predates the parent-verifier fixes. Guest sources,
toolkit, launch/resource functions and the pre-exit path are unchanged; AST/source
checks record that equivalence. Only post-success receipt/save verification and
activation ordering changed. This is an exact historical incomplete disposition,
not a claim of another main run under the final parent.

The fixed execution allowlist denies Ghidra's GNU demangler subprocess. Missing
PDBs, timeouts and analysis/unclassified errors remain in private receipts. A
batch error conservatively prevents completed-pass qualification for all selected
programs; the ledger distinguishes that policy from each program's own timeout or
Error bookmarks. The known offline host-CA fallback diagnostic is retained
separately because Ghidra uses the pinned JDK trust store and networking is denied.

Before comprehensive main-module inventory, qualify a longer CPU import or a
reviewed loader-performance improvement while retaining complete mapping/data.
Required demangling/symbol support and all uncertain boundaries, signatures,
indirect targets and types still need review. No original variable total, complete
function census, rebuilt game source, native menu or gameplay follows from this
qualification. Phase two remains unstarted.

## Reproduction and private acceptance evidence

The generic service, fixture sources/compiler helper and model tests are tracked.
Exact foreground argv and source/tool/settings fingerprints are in each private
`service.run.json`, `core.json`, request and artifact manifest. Choose fresh labels
for reruns; existing evidence is never overwritten. See
[the service operation and limits](../docs/persistent-analysis.md).

Recorded checks include the original strict helper running
`/src/tests/test_whole_module.py` from the reviewed fourteen-test snapshot, the
finite authored/native stage scripts, `final_source_checks.py`, and the data-only
`audit_phase_one.py`. No test/game execution escalates.

Private evidence lives under `work/private/phase1-011/`: final module dispositions,
technical and prerequisite audits, resource summary, acceptance matrix, complete
artifact manifest, active saved project and all failed-attempt diagnostics.
Original profiles and both current campaign launch gates remain unchanged.
