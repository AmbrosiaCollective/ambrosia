# Portable startup recovery

This document describes the first integration milestone within the broader
[full recovered-source native engine goal](../GOAL.md). The goal file expands
the project through the actual game menu, offline gameplay and tested native
platforms; this historical startup design and its evidence keep their scope.

The deliverable is buildable recovered engine source with direct native host
backends. The current milestone is Linux x86-64 startup through the pinned
reference's initialized visible window and resource state, before a rendered
frame. Proximity to the first frame must be measured, not inferred from a black
window. A partial replacement that still executes original game instructions
is an intermediate experiment, not completion.

Recovered engine code belongs in portable C++. Binary addresses, executable
fingerprints, original calling conventions, compiler layout assumptions and
recovery evidence belong to separate private target records. Explicit-width
fields and byte-order handling preserve serialized layouts; native pointers
must not silently substitute for console GPU addresses. CPU and shader
consumers must agree before changing shared representations.

Memory, threads, clocks, files, windows and graphics belong behind narrow
native interfaces. The final recovered engine calls those interfaces directly,
without requiring a console API compatibility frontend. Existing native
backends can be reused. Original executable/library code is used only as an
isolated reference during development, not by the final startup executable.
Available suitable library source may be rebuilt instead of recovered.

Analysis tooling should separate executable formats, instruction-set decoding,
dependency records and recovery scheduling. The first frontend supports AMD64
PE; this is an implementation boundary, not a claim of universal support.
Other formats and CPUs need their own reviewed adapters and fixtures. Host
portability likewise needs implemented/tested backends and compiler coverage.
Linux x86-64 is currently the only verified recovery/test host.

## First dependency pass

`tools/startup_graph.py` reads entry/TLS roots and named import slots, then
follows bounded direct calls, tails and conditional control flow. Capstone
supplies flow operands and LLVM independently verifies instruction lengths.
It records unresolved indirect calls, data references, pending work and limits.
Unwindless code receives only a 256-byte exploratory window. This static
overapproximation is neither a dynamic startup trace nor recovered source.
Address-taken callbacks, constructors reached through tables, exception edges,
delay imports and other binaries remain explicit follow-up work.

All per-target graphs, disassembly and source stay in ignored private work.
The existing reviewed strict profile suffices for this read-only analysis;
it does not execute game code or require graphics/display access. Qualify
synthetic imports, TLS, branches, direct/indirect calls and rejection controls
before opening the actual input.

Reviewed callback-array extents can be supplied separately from code roots.
The frontend validates a readable nonexecuting pointer array and executable
targets, then follows those dependencies without executing them. Each array is
bounded to 4,096 pointers, at most 16 arrays; duplicate roots retain provenance
without duplicate analysis. This is a target-specific assertion of table shape,
not automatic type recovery or a complete callback census.

LLVM18 reports LOCK separately. The adapter combines one such prefix with a
complete allowlisted memory operation, rejects truncated/register-only forms,
and still requires Capstone's independently decoded total length to agree.
Unsupported encodings remain explicit stops.

The canonical recovered component source is maintained separately from probes
under ignored private work. It contains ordinary native C++ and typed dependency
declarations; test controls and original-ABI bridges stay outside that tree.
Its library-only CMake project is built with the separate compiler-only
`tools/build_core.py` for the preserved one-unit revision. The separate
`tools/build_components.py` supports up to sixteen manifest-listed C++ units
within the same source/artifact and compiler-resource bounds. It validates all
unit paths and coverage, derives an exact library-only CMake recipe, checks
every unit's syntax, and runs sixteen guards in the command's own namespace
before each step. Neither compiler helper runs its output.
An exact-source flattened probe independently qualifies recovered behavior.
Unimplemented native dependencies remain explicit, not successful placeholders.

## Storage

Reuse existing read-only game inputs and the installed toolkit. Do not copy the
package or create a full Ghidra project for each small function. Preserve
historical evidence, use bounded batches and refuse overwrites. The first
reference snapshot is capped at 64 MiB and leaves at least 16 GiB filesystem
headroom; it contains hash-verified runtime source and the tested artifact, not
another game/package copy. Current graph output is capped at 7 MiB per batch.
Record actual bytes and available space before larger work. Resource limits
must produce explicit pending work rather than silently implying completeness.
