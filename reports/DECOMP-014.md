# Focused persistent startup bodies and reference graph

Status: in progress. The user resumed phase two and requested another milestone.
This bounded milestone establishes independently checked startup-function bodies
in a copy of the retained whole-program project, exports decompiler candidates
with caller/data evidence, verifies persistence, then stops for review. Full
phase-two acceptance and source-only rebuilding remain open.

Use complete original PE context, not remapped function snapshots. Prepare a
bounded startup plan in the original strict sandbox using independent Capstone /
LLVM boundaries. Only fully enumerated bounded local control flow is admitted;
unknown outgoing calls remain explicit dependencies and unresolved jumps are held.
Ghidra disassembles only planned addresses without general auto-analysis, computes
its own function body and admits it only on exact instruction/body agreement.
No target instructions execute. Copy verified origin state and retain it unchanged;
source/tool/request/database/export identities and terminal save checks gate a
new active generation. Read-only reopen must reproduce the bodies and exports.

The new fixed focused guard retains the 41-check large-database restrictions and
resources. Only modes, fixed script identity and `-noanalysis` processing differ.
CPU900/960, wall1200, 1GiBfiles, 2GiBheap, 64GiBAS, 8GiBdata/sampledRSS, 64tasks,
512FD, privacy/network/process/W+X and input restrictions remain unchanged.
The focused plan admits at most32 functions, 8192 instructions, 4KiB per extent
and64KiB total original bytes. Reports and C candidates are bounded private
artifacts, not buildable recovered source or original identifier/type claims.
Qualify authored whole-PE import-state copies, omission/byte/boundary controls
and persistence before applying this separate service to main-program data.


Six strict focused-plan tests pass. Fresh authored fixture bodies first saved and
reopened with byte-identical decompiler candidates (17/100/37-byte bodies).
All 41 guards and writable-script/request omissions passed. A wrong-byte plan
fails despite Ghidra zero exit and never activates a checkpoint.

The omitted-return negative control exposed an insufficient admission rule:
matching planned/computed address sets alone could accept a body truncated before
its return. That invalid fresh fixture checkpoint is preserved and excluded from
qualification. The correction checks every fallthrough and jump explicitly before
accepting the body; the parent requires the closure-check flag. No real input
has yet been processed by the focused service. Repeat fresh authored qualification
and both negative controls before main use; prior profiles remain unchanged.

Final authored qualification passes: all three genuine bodies are explicitly
flow-closed, save/reopen, and reproduce byte-identical C candidates. The wrong-
byte control reports its intended hash error. The return-truncated plan now
holds its third body for escaping fallthrough; the required body-count gate
rejects the pass and never activates it. All 41 guards, both writable omissions,
and six final-source strict plan tests pass. The main startup plan independently
admits32 bodies /844 instructions /3417 original bytes; held/pending nodes and
unknown outgoing call dependencies remain explicit. The whole input/project,
not a remapped snapshot, will supply Ghidra context for the real focused pass.
