# Thread initialization recovery

The startup map exposed a prefix-decoding limitation at the startup lock and a
fixed table traversed by the first TLS callback. This work follows those measured
dependencies; the native reference and both other workers remain unchanged.

## Analysis prerequisite

LLVM18 returns LOCK as a separate one-byte item; Capstone reports the complete
instruction. Authored probes confirm this and show LLVM accepting a bare prefix
as an item. The adapter now combines one prefix with a complete allowlisted
memory operation. Truncated/register-only/unsupported forms fail explicitly;
Capstone's independently decoded total length must still agree.

The prefix cases fail against the actual previous decoder: three failures and
one error across eighteen tests. The corrected decoder passes all eighteen,
plus eleven retained PE/LLVM cases. Two callback-table cases bring the final
graph suite to twenty passing tests. They independently check table contents,
code targets, data permissions, alignment/size limits and deduplication. Every
run uses the original strict sandbox and its eleven guards.

Checked TLS callback bounds describe fifteen non-null initializer pointers.
The frontend admits these as explicit roots and analyzes 256 nodes and 8,643
instructions in 1.213 seconds, with 274,374,656 bytes sampled peak RSS. It records
624 direct edges, 140 named-import edges and 36 unresolved indirect edges;
51 nodes remain pending. The startup-lock node now reaches return without a
decode stop. The larger graph retains one decode and one instruction-budget
stop, with other range/control stops explicit. No game code executes. Static
coverage is neither dynamic coverage nor a complete function inventory.

## Recovered component

Readable private C++ implements the first TLS dispatcher's state and ordered
callback loop. It handles attach reason, distinguishes initialization equal to
one, publishes initialization before callbacks, skips null entries and blocks
recursive initialization. Native state and a callback span replace PE addresses
and Windows TLS addressing. The recovery makes no syscall or original-code call.

The oracle preserves the exact 102 original instruction bytes unmodified at a
new private address. Four RIP-relative cells retain their original relative
positions within one 32 MiB anonymous virtual reservation: TLS index, callback
array bounds and guard-dispatch pointer. The first page transitions from RW to
private RX; data remains nonexecuting. Existing strict 512 MiB address-space
and CPU/FD/file restrictions are unchanged. This is transient virtual memory,
not disk use or a 32 MiB resident-memory claim.

A fixed compiled test bridge supplies four instrumented Microsoft-ABI callbacks
and a bounded guard-dispatch trampoline. It temporarily installs the prepared
private GS context around original entry and verifies/restores its prior value.
The native recovery calls native callbacks directly. The bridge's original ABI
and context are validation machinery, not recovered-engine dependencies.

Both C++ units build through the original compiler-only helper. Nine guard
checks pass; a writable-source omission fails before compilation. Full input,
instructions/branches, source, decoder/tool and ELF identities gate entry.
A synthetic GS roundtrip and 640 native/model comparisons pass before original
execution; the late-initialization control differs in 90 cases. Synthetic tests
mount no game input. No guest/test execution is escalated.

All 1,280 original/native/model comparisons pass. Coverage includes fifteen-slot
tables, null entries, order, five reasons, four initial state values, two TLS
indices and reentry on/off. There are 78 attempted/rejected recursive calls.
The late-flag control differs in 180 cases. Every original call restores GS;
non-state bytes and unused TLS storage remain unchanged. Static admission takes
0.960 seconds; synthetic checks 0.153 seconds; original comparisons 1.012 seconds
with 264,548,352 bytes sampled peak RSS. All exit 0 without timeout/watchdog
failure. Full input and artifact hashes match afterward.

Actual title initializer functions are not executed by this oracle. Exceptions,
asynchronous/concurrent execution, arbitrary callback side effects, live-loader
integration and other host builds remain unverified. No source-only window,
game frame, complete startup or all-input equivalence is claimed.

## Provenance and next dependency

Current paginated PR/issue bodies and heads match DECOMP-004. Comments, submitted
reviews and inline discussions on all three PRs remain empty. Open dependency/CI
work does not overlap this local recovery. No public claim, publication or remote
mutation. Sources: [PRs](https://github.com/AmbrosiaCollective/ambrosia/pulls) and
[issues](https://github.com/AmbrosiaCollective/ambrosia/issues).

No package, dependency or shader downloads/builds are needed. Existing input,
toolkit and reference are reused; bytes, recovered C++, artifacts and raw
diagnostics stay ignored/private. Next work follows the CRT entry chain and its
initializer arrays, then native game-entry dependencies. The full source-only
startup goal remains open.
