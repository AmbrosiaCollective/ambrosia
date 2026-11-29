# Ambrosia decompilation workspace

This is the independent, local decompilation track. The sibling native-menu
worktree and build/launch checkout belong to their existing workers.

- Use CLI tools only. No publication or remote mutations without task-specific
  user instruction. No subagents without an explicit delegation request.
- Keep executable bytes, addresses, disassembly, recovered title-derived source,
  private manifests, compiled probes and raw diagnostics under ignored `work/`.
  Never stage them, including force-add. Private recovery is not an upstream PR.
- Generic analysis tools, synthetic fixtures and redacted reports may be committed.
- Inputs are read-only. Pin the image fingerprint and tools before analysis.
  No package acquisition, decryption, keys or online title services.
- Inspect executable code and imports before running it. Use the enclosing
  workspace's reviewed strict isolation launcher with default outer permissions.
  Never escalate analysis, guest, test or recovered-code execution.
- The fixed compiler probe reuses the pinned original compiler filter/limits.
  It only builds two reviewed C++ sources and never runs output. Pass its
  fail-closed guard and writable-source omission before using compiled output.
- A recovered leaf must be independently reviewed, bounded and fingerprinted.
  Gate execution on input/source/artifact hashes. Never map W+X memory; use a
  private RW-to-RX transition and validate final permissions before entry.
- Record actual original-versus-recovered comparisons separately from synthetic
  format tests. A finite corpus does not prove all-input equivalence, establish
  a function's original name/type, or verify integration with the game.
