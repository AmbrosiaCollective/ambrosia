# Phase-zero read-only inventory profile

The separate `tools/run_input_inventory_isolated.py` launcher admits only
`/review/phase0_inventory.py scan` and uses its separate bootstrap. It preserves
the original strict helper's filesystem, credential, network, process and
read-only-source controls, 512 MiB address space, 8 MiB output-file cap and 64 FDs.
It changes only the CPU budget to 600/660 seconds and parent wall ceiling to
3,600 seconds for streaming hashes of the measured 110-file, 224,056,800,381-byte
existing input tree. The largest file is over 70 GiB; old tiny-test budgets are
not a sensible full-input hash budget. No game bytes are copied or executed.

Fourteen checks precede entry: all eleven strict checks plus exact CPU/address/
file-budget checks. Validate an authored scan and a writable-source omission
before real input use. Tests of the parser itself still use the unchanged strict
helper. Output and individual read buffers remain bounded; this is not a hard
RSS cap. The guest cannot create processes, use the network, access GPU/display
devices or see host home/credentials. Original launchers/profiles are unchanged.

The scanner hashes every regular file with before/after identities and checks
tree membership and all saved identities again before its completion event.
It never extracts ZIP members, loads PE modules or enters target code. ZIP
metadata and PE imports/delay imports/exports/forwarders/relocations/debug/TLS/
exception metadata are private records. Explicit prior-reviewed constructor
table annotations are fingerprint-keyed; absent annotations remain unresolved.
DLL string candidates are not proof of runtime loading. An absent completion
event or parser error is an incomplete inventory regardless of partial output.

The parser distinguishes directoryless nonexecuting PE data catalogs from CPU
modules and admits exported zero-fill data without inventing file-backed bytes.
One relative-path string order governs both initial and final tree membership.
Final acceptance recomputes every hash. An experimental stat-only hash cache
failed a rapid same-size rewrite control and was removed; no cached hashes enter
the completed inventory. Intermediate failures and the rejected experiment stay
private as diagnostic evidence.

`tools/phase0_reference.py` separately verifies the frozen snapshot against its
manifest, compiler inputs/artifact and service hashes, then measures historical
guest/host/window receipts. It rejects wrong stops, reordered milestones, failed
isolation, timeouts and changed snapshot members. Its output distinguishes
observed startup events from unknown file attribution, scheduling and pixels;
it does not execute the reference or convert a shown window into menu evidence.

Read target-derived output only from ignored evidence. Freeze the scanner,
imports, launcher and bootstrap identities in the private phase-zero receipt.
This profile does not qualify whole-program Ghidra analysis or start phase one.
