// Static evidence only. Source snapshots and every output remain private.
// @category Ambrosia.Decompilation
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.SourceType;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

public class StartupBatch extends GhidraScript {
    private record Step(long address, int size, String kind) {}
    private record Target(long address, int offset, int size, String hash, List<Step> steps) {}

    private void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalStateException(message);
        }
    }

    private String digest(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private Address address(long value) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private void checkProtections() throws Exception {
        for (String line : Files.readAllLines(Path.of("/proc/self/maps"))) {
            String permissions = line.split("\\s+")[1];
            require(!(permissions.contains("w") && permissions.contains("x")), "WX mapping detected");
        }
    }

    private List<Target> readPlan(byte[] snapshot) throws Exception {
        byte[] bytes = Files.readAllBytes(Path.of("/input/plan.tsv"));
        require(bytes.length > 0 && bytes.length <= 262144, "Plan size exceeds bound");
        String plan = new String(bytes, StandardCharsets.US_ASCII);
        require(Arrays.equals(bytes, plan.getBytes(StandardCharsets.US_ASCII)), "Non-ASCII plan");
        String[] lines = plan.split("\n");
        require(lines.length > 1 && lines[0].equals("ambrosia-batch-v1\t" + digest(snapshot)),
                "Snapshot identity mismatch");
        List<Target> targets = new ArrayList<>();
        int offset = 0;
        int steps = 0;
        for (int index = 1; index < lines.length; index++) {
            String[] fields = lines[index].split("\t", -1);
            if (fields[0].equals("F")) {
                require(fields.length == 5 && targets.size() < 32, "Invalid target record");
                require(fields[1].matches("[0-9a-f]{1,16}")
                        && fields[2].matches("[0-9]{1,5}") && fields[3].matches("[0-9]{1,5}"),
                        "Invalid target encoding");
                long start = Long.parseUnsignedLong(fields[1], 16);
                int begin = Integer.parseInt(fields[2]);
                int size = Integer.parseInt(fields[3]);
                require(start >= 0x10000 && size >= 1 && size <= 4096
                        && start <= Long.MAX_VALUE - size && begin == offset
                        && begin + size <= snapshot.length, "Invalid target extent");
                for (Target other : targets) {
                    require(start + size <= other.address() || start >= other.address() + other.size(),
                            "Overlapping target bodies");
                }
                require(fields[4].equals(digest(Arrays.copyOfRange(snapshot, begin, begin + size))),
                        "Target hash mismatch");
                targets.add(new Target(start, begin, size, fields[4], new ArrayList<>()));
                offset += size;
            } else {
                require(fields[0].equals("I") && fields.length == 4 && !targets.isEmpty(),
                        "Invalid instruction record");
                require(fields[1].matches("[0-9a-f]{1,16}") && fields[2].matches("[0-9]{1,2}"),
                        "Invalid instruction encoding");
                long start = Long.parseUnsignedLong(fields[1], 16);
                int size = Integer.parseInt(fields[2]);
                Target target = targets.getLast();
                List<Step> previous = target.steps();
                require(start >= target.address() && start <= target.address() + target.size() - size
                        && size >= 1 && size <= 15, "Invalid instruction extent");
                require(previous.isEmpty() || start >= previous.getLast().address() + previous.getLast().size(),
                        "Overlapping or unordered instructions");
                require(List.of("normal", "call", "jump", "conditional", "return", "trap").contains(fields[3]),
                        "Unsupported flow kind");
                previous.add(new Step(start, size, fields[3]));
                require(++steps <= 8192, "Instruction budget exceeded");
            }
        }
        require(!targets.isEmpty() && offset == snapshot.length, "Incomplete snapshot coverage");
        for (Target target : targets) {
            require(!target.steps().isEmpty() && target.steps().getFirst().address() == target.address(),
                    "Missing target entry");
        }
        return targets;
    }

    private void checkStep(Instruction instruction, Step expected) {
        require(instruction != null && instruction.getAddress().equals(address(expected.address()))
                && instruction.getLength() == expected.size(), "Independent instruction boundary mismatch");
        var flow = instruction.getFlowType();
        String kind;
        if (List.of("INT3", "UD2").contains(instruction.getMnemonicString().toUpperCase())) {
            kind = "trap";
        } else if (flow.isCall()) {
            kind = "call";
        } else if (flow.isJump()) {
            kind = flow.isConditional() ? "conditional" : "jump";
        } else if (instruction.getMnemonicString().equalsIgnoreCase("RET")) {
            kind = "return";
        } else {
            require(!flow.isTerminal(), "Unexpected terminal instruction");
            kind = "normal";
        }
        require(kind.equals(expected.kind()), "Independent instruction flow mismatch");
    }

    @Override
    public void run() throws Exception {
        require(Arrays.equals(getScriptArgs(), new String[] {"/output"}), "Unexpected script arguments");
        checkProtections();
        byte[] snapshot = Files.readAllBytes(Path.of("/input/sample.exe"));
        require(snapshot.length >= 1 && snapshot.length <= 65536, "Snapshot size exceeds bound");
        List<Target> targets = readPlan(snapshot);
        List<Function> oldFunctions = new ArrayList<>();
        for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
            oldFunctions.add(function);
            require(oldFunctions.size() <= 32, "Unexpected cached functions");
        }
        for (Function function : oldFunctions) {
            currentProgram.getFunctionManager().removeFunction(function.getEntryPoint());
        }
        // Replace the packed loader block with disjoint original-address blocks.
        // Relative instructions remain unchanged; absent data/dependencies stay absent.
        for (var block : currentProgram.getMemory().getBlocks()) {
            currentProgram.getMemory().removeBlock(block, monitor);
        }
        List<Function> functions = new ArrayList<>();
        int ordinal = 0;
        for (Target target : targets) {
            byte[] code = Arrays.copyOfRange(snapshot, target.offset(), target.offset() + target.size());
            var block = currentProgram.getMemory().createInitializedBlock("candidate_" + ordinal,
                    address(target.address()), new ByteArrayInputStream(code), code.length, monitor, false);
            block.setRead(true);
            block.setWrite(false);
            block.setExecute(true);
            AddressSet body = new AddressSet();
            for (Step step : target.steps()) {
                Address start = address(step.address());
                Address end = start.add(step.size() - 1);
                AddressSet restricted = new AddressSet(start, end);
                DisassembleCommand command = new DisassembleCommand(start, restricted, false);
                require(command.applyTo(currentProgram, monitor), "Bounded disassembly failed");
                checkStep(getInstructionAt(start), step);
                body.addRange(start, end);
            }
            Function function = currentProgram.getFunctionManager().createFunction(
                    "startup_candidate_" + ordinal, address(target.address()), body, SourceType.USER_DEFINED);
            require(function != null && function.getBody().equals(body), "Function body changed");
            functions.add(function);
            ordinal++;
        }
        DecompInterface decompiler = new DecompInterface();
        int totalOutput = 0;
        try {
            require(decompiler.openProgram(currentProgram), "Decompiler initialization failed");
            for (int index = 0; index < functions.size(); index++) {
                monitor.checkCancelled();
                var result = decompiler.decompileFunction(functions.get(index), 10, monitor);
                require(result.decompileCompleted() && result.getDecompiledFunction() != null,
                        "A batch target did not decompile");
                String code = result.getDecompiledFunction().getC();
                int bytes = code.getBytes(StandardCharsets.UTF_8).length;
                require(bytes <= 65536 && (totalOutput += bytes) <= 2097152, "Output bound exceeded");
                Files.writeString(Path.of("/output", String.format("target-%02d.c", index)), code,
                        StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW);
            }
        } finally {
            decompiler.dispose();
        }
        checkProtections();
        Files.writeString(Path.of("/output/batch.json"), "{\"completed\":true,\"targets\":"
                + functions.size() + ",\"output_bytes\":" + totalOutput
                + ",\"game_code_executed\":false,\"whole_image_context\":false,\"no_wx_maps\":true}\n",
                StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW);
    }
}
