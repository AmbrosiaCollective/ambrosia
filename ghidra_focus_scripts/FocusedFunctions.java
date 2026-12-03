// Focused full-program body agreement. Input code is data and is never executed.
// @category Ambrosia.Decompilation
import com.google.gson.*;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.*;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

public class FocusedFunctions extends HeadlessScript {
    private void require(boolean condition, String message) {
        if (!condition) throw new IllegalStateException(message);
    }

    private String hash(byte[] value) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value));
    }

    private Address at(long rva) {
        return currentProgram.getImageBase().add(rva);
    }

    private void memoryCheck() throws Exception {
        for (String line : Files.readAllLines(Path.of("/proc/self/maps"))) {
            String flags = line.split("\\s+")[1];
            require(!(flags.contains("w") && flags.contains("x")), "Writable executable map");
        }
    }

    private JsonArray ranges(AddressSetView set) {
        JsonArray result = new JsonArray();
        for (AddressRange range : set.getAddressRanges()) {
            JsonObject row = new JsonObject();
            row.addProperty("begin", range.getMinAddress().subtract(currentProgram.getImageBase()));
            row.addProperty("end", range.getMaxAddress().subtract(currentProgram.getImageBase()) + 1);
            result.add(row);
        }
        return result;
    }

    private AddressSet planned(JsonObject target) {
        AddressSet result = new AddressSet();
        for (JsonElement element : target.getAsJsonArray("instructions")) {
            JsonObject row = element.getAsJsonObject();
            Address begin = at(row.get("rva").getAsLong());
            result.add(begin, begin.add(row.get("size").getAsInt() - 1));
        }
        return result;
    }

    private void validateBytes(JsonObject request) throws Exception {
        JsonObject module = request.getAsJsonObject("module");
        require(currentProgram.getName().equals(module.get("name").getAsString()), "Wrong program");
        require(currentProgram.getImageBase().getOffset() == module.get("image_base").getAsLong(), "Wrong image base");
        require(currentProgram.getLanguageID().toString().equals("x86:LE:64:default")
                && currentProgram.getCompilerSpec().getCompilerSpecID().toString().equals("windows"), "Wrong processor/compiler");
        var files = currentProgram.getMemory().getAllFileBytes();
        require(files.size() == 1, "Original byte context missing");
        var file = files.get(0);
        require(file.getSize() == module.get("bytes").getAsLong(), "Original byte size differs");
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] chunk = new byte[65536];
        for (long cursor = 0; cursor < file.getSize();) {
            monitor.checkCancelled();
            int count = (int) Math.min(chunk.length, file.getSize() - cursor);
            require(file.getOriginalBytes(cursor, chunk, 0, count) == count, "Short original byte read");
            digest.update(chunk, 0, count);
            cursor += count;
        }
        require(HexFormat.of().formatHex(digest.digest()).equals(module.get("sha256").getAsString()), "Original byte identity differs");
        for (JsonElement element : request.getAsJsonObject("plan").getAsJsonArray("targets")) {
            JsonObject target = element.getAsJsonObject();
            int length = (int) (target.get("end_rva").getAsLong() - target.get("rva").getAsLong());
            require(length > 0 && length <= 4096, "Target byte extent exceeds bound");
            byte[] value = new byte[length];
            require(currentProgram.getMemory().getBytes(at(target.get("rva").getAsLong()), value) == length,
                    "Target bytes unavailable");
            require(hash(value).equals(target.get("code_sha256").getAsString()), "Target code hash differs");
        }
    }

    private JsonObject inspectTarget(JsonObject target, boolean mutate, int index, DecompInterface decompiler) throws Exception {
        long rva = target.get("rva").getAsLong();
        Address entry = at(rva);
        AddressSet expected = planned(target);
        JsonObject result = new JsonObject();
        result.addProperty("rva", rva);
        result.addProperty("independent_instruction_count", target.getAsJsonArray("instructions").size());
        result.add("planned_body", ranges(expected));
        if (mutate) {
            DisassembleCommand command = new DisassembleCommand(expected, expected, false);
            command.enableCodeAnalysis(false);
            require(command.applyTo(currentProgram, monitor), "Focused disassembly command failed");
        }
        JsonArray instructions = new JsonArray();
        JsonArray references = new JsonArray();
        JsonArray closureIssues = new JsonArray();
        for (JsonElement element : target.getAsJsonArray("instructions")) {
            JsonObject source = element.getAsJsonObject();
            Instruction instruction = currentProgram.getListing().getInstructionAt(at(source.get("rva").getAsLong()));
            require(instruction != null && instruction.getLength() == source.get("size").getAsInt(),
                    "Independent instruction boundary mismatch");
            JsonObject row = new JsonObject();
            row.addProperty("rva", source.get("rva").getAsLong());
            row.addProperty("size", instruction.getLength());
            row.addProperty("ghidra", instruction.toString());
            instructions.add(row);
            Address fallthrough = instruction.getFallThrough();
            if (fallthrough != null && !expected.contains(fallthrough)) {
                closureIssues.add("fallthrough escapes planned body at " + instruction.getAddress());
            }
            var flow = instruction.getFlowType();
            if (flow.isJump()) {
                if (flow.isComputed()) {
                    closureIssues.add("unresolved computed jump at " + instruction.getAddress());
                }
                for (Address destination : instruction.getFlows()) {
                    if (expected.contains(destination)) {
                        if (currentProgram.getListing().getInstructionAt(destination) == null) {
                            closureIssues.add("internal jump lacks instruction boundary at " + destination);
                        }
                    } else if (flow.isConditional() || getFunctionAt(destination) == null) {
                        closureIssues.add("unjustified outgoing jump at " + instruction.getAddress());
                    }
                }
            }
            for (var reference : instruction.getReferencesFrom()) {
                JsonObject edge = new JsonObject();
                edge.addProperty("source_rva", source.get("rva").getAsLong());
                edge.addProperty("type", reference.getReferenceType().toString());
                edge.addProperty("operand", reference.getOperandIndex());
                Address destination = reference.getToAddress();
                edge.addProperty("target", destination.toString());
                edge.addProperty("semantic_edge_proven", false);
                if (destination.isMemoryAddress()) {
                    edge.addProperty("target_rva", destination.subtract(currentProgram.getImageBase()));
                    var block = currentProgram.getMemory().getBlock(destination);
                    if (block != null) {
                        edge.addProperty("memory_block", block.getName());
                        edge.addProperty("initialized", block.isInitialized());
                        if (block.isInitialized() && !block.isExecute()) {
                            int count = (int) Math.min(16, block.getEnd().subtract(destination) + 1);
                            byte[] value = new byte[count];
                            currentProgram.getMemory().getBytes(destination, value);
                            edge.addProperty("data_prefix_hex", HexFormat.of().formatHex(value));
                        }
                    }
                    var data = currentProgram.getListing().getDefinedDataContaining(destination);
                    if (data != null) {
                        edge.addProperty("database_data_type", data.getDataType().getPathName());
                        edge.addProperty("database_data_length", data.getLength());
                        edge.addProperty("type_semantics_verified", false);
                    }
                }
                references.add(edge);
                require(references.size() <= 32768, "Reference output exceeds bound");
            }
        }
        result.add("instructions", instructions);
        result.add("references", references);
        result.add("control_flow_issues", closureIssues);
        result.addProperty("control_flow_closed", closureIssues.isEmpty());
        if (!closureIssues.isEmpty()) {
            result.addProperty("accepted_body", false);
            result.addProperty("held_reason", "Planned body has unaccounted fallthrough or jump flow");
            return result;
        }
        AddressSetView computed = CreateFunctionCmd.getFunctionBody(currentProgram, entry, false, monitor);
        result.add("ghidra_computed_body", ranges(computed));
        Function function = getFunctionAt(entry);
        if (!expected.equals(computed)) {
            result.addProperty("accepted_body", false);
            result.addProperty("held_reason", "Ghidra body differs from independently decoded local control flow");
            return result;
        }
        if (mutate) {
            if (function == null) {
                function = currentProgram.getFunctionManager().createFunction(null, entry, computed, SourceType.ANALYSIS);
            } else {
                function.setBody(computed);
            }
        }
        require(function != null && expected.equals(function.getBody()), "Saved body differs from independently computed body");
        result.addProperty("accepted_body", true);
        result.addProperty("body_bytes", function.getBody().getNumAddresses());
        result.addProperty("name", function.getName());
        result.addProperty("prototype", function.getPrototypeString(false, true));
        result.addProperty("signature_semantics_verified", false);
        decompiler.flushCache();
        JsonArray incoming = new JsonArray();
        var iterator = currentProgram.getReferenceManager().getReferencesTo(entry);
        while (iterator.hasNext()) {
            var reference = iterator.next();
            JsonObject caller = new JsonObject();
            caller.addProperty("source", reference.getFromAddress().toString());
            caller.addProperty("type", reference.getReferenceType().toString());
            incoming.add(caller);
            require(incoming.size() <= 4096, "Incoming reference output exceeds bound");
        }
        result.add("incoming_database_references", incoming);
        result.addProperty("incoming_reference_coverage_complete", false);
        DecompileResults value = decompiler.decompileFunction(function, 15, monitor);
        result.addProperty("decompile_completed", value.decompileCompleted() && value.getDecompiledFunction() != null);
        result.addProperty("decompile_diagnostic", value.getErrorMessage());
        if (value.decompileCompleted() && value.getDecompiledFunction() != null) {
            byte[] candidate = value.getDecompiledFunction().getC().getBytes(StandardCharsets.UTF_8);
            require(candidate.length <= 65536, "Decompiler candidate exceeds bound");
            String filename = String.format("candidate-%02d.c", index);
            Files.write(Path.of("/output", filename), candidate, StandardOpenOption.CREATE_NEW);
            result.addProperty("candidate_file", filename);
            result.addProperty("candidate_sha256", hash(candidate));
        }
        return result;
    }

    @Override
    public void run() throws Exception {
        memoryCheck();
        String[] args = getScriptArgs();
        require(args.length == 2 && List.of("focus", "inspect").contains(args[0]), "Invalid focused operation");
        byte[] encoded = Files.readAllBytes(Path.of("/input/request.json"));
        require(encoded.length <= 1024 * 1024 && hash(encoded).equals(args[1]), "Focused request hash differs");
        JsonObject request = JsonParser.parseString(new String(encoded, StandardCharsets.UTF_8)).getAsJsonObject();
        require(request.get("schema").getAsInt() == 1, "Wrong request schema");
        validateBytes(request);
        JsonArray targets = request.getAsJsonObject("plan").getAsJsonArray("targets");
        require(targets.size() > 0 && targets.size() <= 32, "Wrong focus target count");
        DecompInterface decompiler = new DecompInterface();
        JsonArray results = new JsonArray();
        int accepted = 0;
        try {
            require(decompiler.openProgram(currentProgram), "Cannot open full program in decompiler");
            int index = 0;
            for (JsonElement target : targets) {
                JsonObject value = inspectTarget(target.getAsJsonObject(), args[0].equals("focus"), index++, decompiler);
                results.add(value);
                if (value.get("accepted_body").getAsBoolean()) accepted++;
            }
        } finally {
            decompiler.dispose();
        }
        memoryCheck();
        JsonObject result = new JsonObject();
        result.addProperty("schema", 1);
        result.addProperty("mode", args[0]);
        result.addProperty("request_sha256", args[1]);
        result.addProperty("input_sha256", request.getAsJsonObject("module").get("sha256").getAsString());
        result.addProperty("accepted_bodies", accepted);
        result.addProperty("requested_bodies", targets.size());
        result.add("functions", results);
        result.addProperty("listing_instructions", currentProgram.getListing().getNumInstructions());
        result.addProperty("full_autoanalysis_run", false);
        result.addProperty("target_code_executed", false);
        result.addProperty("no_wx_maps", true);
        result.addProperty("semantic_recovery_complete", false);
        result.addProperty("inspection_complete", true);
        String text = new GsonBuilder().setPrettyPrinting().create().toJson(result) + "\n";
        require(text.getBytes(StandardCharsets.UTF_8).length <= 7 * 1024 * 1024, "Focus receipt exceeds bound");
        Files.writeString(Path.of("/output/report.pending.json"), text, StandardOpenOption.CREATE_NEW);
        Files.move(Path.of("/output/report.pending.json"), Path.of("/output/report.json"), StandardCopyOption.ATOMIC_MOVE);
    }
}
