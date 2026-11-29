# Autonomous decompilation pipeline, built under an execution hold

2026-11-28. Local Linux x86-64; bundled Ghidra 12.2/JDK 25, LLVM 18, Capstone and GCC.

The user requested the complete pipeline before starting work on targets. The
initial full implementation was assembled before validation, and subsequent
corrections were revalidated using authored synthetic inputs. The tracked launch hold and
private production configuration remain disabled. No production campaign,
background process, schedule or recurring sitrep is started.

## Implementation

The foreground controller connects bounded discovery, a persistent Ghidra
project, independent LLVM/Capstone checks, the reviewed isolated compiler and
the existing differential harness. Input, toolchain, registry, source and ELF
hashes gate use. Durable atomic state, one campaign lock, fresh retry attempts,
timeouts, resource/output watchdogs and nonzero failure exits preserve evidence
and prevent a failed stage from advancing.

Ghidra pseudocode and partial references are private analysis evidence. Only
explicitly reviewed C++ and harness contracts enter execution; an unfamiliar
candidate goes to the held queue. The initial production registry covers the
existing DECOMP-001 recovery. New ABI/memory/dependency domains require their
own reviewed contract and adapter. The pipeline does not install replacements
into the native runtime.

The fixed Ghidra static service uses read-only toolkit/JDK/script/input mounts,
hidden host data, a cleared environment, private hostname, network denial and
fixed executable descriptors. Its Java interpreter/stub window alternates
private pages between RW and RX; the kernel rejects all WX requests. The full
profile, bounds and launch gates are described in
[autonomous-pipeline.md](../docs/autonomous-pipeline.md).

## Validation and limits

Qualification exercises the full chain on a hand-authored tiny PE routine,
including Ghidra decompilation, independent instruction decoding, actual
compilation, original-fixture-versus-recovery comparisons and a wrong-result
negative control. It also checks a held unfamiliar function, resume behavior,
reuse of the saved Ghidra project, fail-closed compiler/static-service omission
controls and all launch holds. These are synthetic integration results, not
retail Ghidra analysis or new game-function recovery.

Final qualification passes **18 controller/CLI tests, 11 format/decoder tests,
32 Ghidra guards**, the compiler writable-source omission, and the Ghidra
writable-script omission. The full authored job produces eight differential
matches and eight detected wrong-result controls. One unfamiliar function
remains held. Resume preserves the single successful attempt and repeats
discovery without rerunning that case. A second Ghidra invocation successfully
opens and processes the saved project. Its decompiler receipts confirm no WX
maps before or after the export.

Final stage times: Ghidra 45.257s, independent checks 0.204s, compiler 0.154s,
differential 0.053s. Persistent-project reuse takes 40.215s. No final timeout,
RSS/output watchdog failure or orphan process is observed. Exact arguments,
return codes and sampled resource observations are in private `*.run.json`.
The final synthetic qualification command is:

```sh
python3 -I -B autonomy/qualify.py --workspace "$WORKSPACE" \
  --toolkit "$WORKSPACE/tools/analysis-toolkit" \
  --toolchain work/private/autonomy/toolchain.json --label qualification-014
```

All raw receipts, failed attempts, private source, targets, compiled adapters,
pseudocode and readiness/configuration records stay in ignored `work/private/`.
Source/receipt fingerprints invalidate readiness when the pipeline changes.
No tool execution or test is escalated; the original compiler/guest profiles
remain unchanged. No host GPU/display access is added.

Retained failed attempts identified and corrected: toolkit legal-file symlinks
in provenance; JVM code/stub executable-memory requests; the ELF interpreter and
JDK child-process error-pipe descriptor requirements; a 128-FD Java startup
limit; JVM internal unnamed local socketpairs; and one-address PE function
placeholders before analysis. Script errors that Ghidra reports with process
exit 0 are rejected by mandatory output receipts and independent checks.
Failed evidence is preserved rather than relabeled as success.

All five current paginated public coordination sources were read and compared
against DECOMP-001: one closed maintenance PR/issue, no review/comment bodies or
overlapping decompilation work. Source links:
[PR1](https://github.com/AmbrosiaCollective/ambrosia/pull/1) and
[issue listing](https://github.com/AmbrosiaCollective/ambrosia/issues).
No public claim or remote mutation was made. One pinned upstream OpenJDK native
launch reference was consulted as data; no implementation was incorporated.
The reference license and pristine bytes are retained separately.

The existing bundle contributes 1,235,641,381 verified bytes across 5,924 pinned
tool/helper records. No tool, package or dependency downloads were required.
Public coordination responses total 24,545 retained bytes; the pinned reference
source is 14,780 bytes. Reference provenance
and exact command/resource records are retained privately. No game acquisition,
decryption, keys or online services are involved. Retail Ghidra import timing,
large-project file budgets and broader function domains remain untested.
