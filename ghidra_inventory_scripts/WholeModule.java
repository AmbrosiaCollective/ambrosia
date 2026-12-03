// Read-only database inventory. The historical whole-module script is unchanged.
// @category Ambrosia.Decompilation
import com.google.gson.*;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.*;

public class WholeModule extends HeadlessScript {
    private static final long SHARD_BYTES = 4L * 1024 * 1024;
    private static final long MODULE_BYTES = 768L * 1024 * 1024;
    private static final long RETURN_BYTES = 1024L * 1024 * 1024;
    private Path output;
    private BufferedWriter writer;
    private long shardBytes;
    private long recordBytes;
    private long startingBytes;
    private long rows;
    private final JsonArray files = new JsonArray();
    private final Map<String, Long> counts = new TreeMap<>();

    private void require(boolean condition, String reason) {
        if (!condition) throw new IllegalStateException(reason);
    }

    private String hash(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }

    private String text(String value) {
        require(value == null || value.length() <= 16384, "Database string exceeds bound");
        return value;
    }

    private String typeName(DataType type) {
        return type == null ? null : text(type.getPathName());
    }

    private void address(JsonObject row, String key, Address value) {
        if (value.isMemoryAddress()) {
            row.addProperty(key + "_rva", value.subtract(currentProgram.getImageBase()));
        } else {
            row.addProperty(key + "_space", value.getAddressSpace().getName());
            row.addProperty(key + "_offset", Long.toUnsignedString(value.getOffset(), 16));
        }
    }

    private void emit(String kind, JsonObject row) throws Exception {
        monitor.checkCancelled();
        row.addProperty("kind", kind);
        String line = row.toString() + "\n";
        int size = line.getBytes(StandardCharsets.UTF_8).length;
        require(size <= 65536 && ++rows <= 10000000, "Database row/count exceeds bound");
        require(recordBytes + size <= MODULE_BYTES && startingBytes + recordBytes + size <= RETURN_BYTES,
                "Database return budget exceeded");
        if (writer == null || shardBytes + size > SHARD_BYTES) {
            if (writer != null) writer.close();
            require(files.size() < 192, "Database shard count exceeds bound");
            String filename = String.format("records-%03d.jsonl", files.size());
            files.add(filename);
            writer = Files.newBufferedWriter(output.resolve(filename), StandardCharsets.UTF_8,
                                            StandardOpenOption.CREATE_NEW);
            shardBytes = 0;
        }
        writer.write(line);
        shardBytes += size;
        recordBytes += size;
        counts.merge(kind, 1L, Long::sum);
    }

    private void wxCheck() throws Exception {
        for (String line : Files.readAllLines(Path.of("/proc/self/maps"))) {
            String flags = line.split("\\s+")[1];
            require(!(flags.contains("w") && flags.contains("x")), "Writable executable map");
        }
    }

    private void originalBytes(JsonObject module) throws Exception {
        var files = currentProgram.getMemory().getAllFileBytes();
        require(files.size() == 1, "Ambiguous original byte context");
        var file = files.get(0);
        require(file.getSize() == module.get("bytes").getAsLong(), "Original byte extent differs");
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[65536];
        for (long cursor = 0; cursor < file.getSize();) {
            monitor.checkCancelled();
            int length = (int) Math.min(buffer.length, file.getSize() - cursor);
            require(file.getOriginalBytes(cursor, buffer, 0, length) == length, "Short original byte read");
            digest.update(buffer, 0, length);
            cursor += length;
        }
        require(HexFormat.of().formatHex(digest.digest()).equals(module.get("sha256").getAsString()),
                "Original image identity differs");
    }

    private void functions() throws Exception {
        var iterator = currentProgram.getFunctionManager().getFunctions(true);
        while (iterator.hasNext()) {
            Function function = iterator.next();
            JsonObject row = new JsonObject();
            address(row, "entry", function.getEntryPoint());
            row.addProperty("name", text(function.getName()));
            row.addProperty("prototype", text(function.getPrototypeString(false, true)));
            row.addProperty("signature_source", function.getSignatureSource().toString());
            row.addProperty("body_bytes", function.getBody().getNumAddresses());
            JsonArray ranges = new JsonArray();
            for (AddressRange range : function.getBody().getAddressRanges()) {
                require(ranges.size() < 4096, "Function range count exceeds bound");
                JsonObject item = new JsonObject();
                address(item, "begin", range.getMinAddress());
                address(item, "last", range.getMaxAddress());
                ranges.add(item);
            }
            row.add("body_ranges", ranges);
            row.addProperty("parameter_count", function.getParameterCount());
            row.addProperty("database_variable_count", function.getAllVariables().length);
            emit("function", row);
        }
    }

    private void types() throws Exception {
        var iterator = currentProgram.getDataTypeManager().getAllDataTypes();
        while (iterator.hasNext()) {
            DataType type = iterator.next();
            JsonObject row = new JsonObject();
            row.addProperty("path", typeName(type));
            row.addProperty("class", type.getClass().getSimpleName());
            row.addProperty("length", type.getLength());
            if (type instanceof Pointer pointer) row.addProperty("referent", typeName(pointer.getDataType()));
            if (type instanceof Array array) {
                row.addProperty("element_type", typeName(array.getDataType()));
                row.addProperty("element_count", array.getNumElements());
                row.addProperty("element_length", array.getElementLength());
            }
            if (type instanceof TypeDef alias) row.addProperty("base_type", typeName(alias.getBaseDataType()));
            if (type instanceof FunctionDefinition definition) {
                row.addProperty("return_type", typeName(definition.getReturnType()));
                JsonArray parameters = new JsonArray();
                for (ParameterDefinition parameter : definition.getArguments()) {
                    require(parameters.size() < 4096, "Function type parameter count exceeds bound");
                    parameters.add(typeName(parameter.getDataType()));
                }
                row.add("parameter_types", parameters);
            }
            emit("type", row);
            DataTypeComponent[] components = type instanceof Structure structure ? structure.getDefinedComponents()
                : type instanceof Union union ? union.getComponents() : new DataTypeComponent[0];
            require(components.length <= 65536, "Composite field count exceeds bound");
            for (DataTypeComponent component : components) {
                JsonObject field = new JsonObject();
                field.addProperty("owner", typeName(type));
                field.addProperty("ordinal", component.getOrdinal());
                field.addProperty("offset", component.getOffset());
                field.addProperty("length", component.getLength());
                field.addProperty("name", text(component.getFieldName()));
                field.addProperty("type", typeName(component.getDataType()));
                if (component.getDataType() instanceof BitFieldDataType bits) {
                    field.addProperty("bit_size", bits.getBitSize());
                    field.addProperty("bit_offset", bits.getBitOffset());
                }
                emit("type_field", field);
            }
        }
    }

    private void listing(JsonObject result) throws Exception {
        var listing = currentProgram.getListing();
        long instructions = 0;
        long instructionBytes = 0;
        var code = listing.getInstructions(true);
        while (code.hasNext()) {
            Instruction instruction = code.next();
            JsonObject row = new JsonObject();
            address(row, "address", instruction.getAddress());
            row.addProperty("length", instruction.getLength());
            row.addProperty("flow", instruction.getFlowType().toString());
            row.addProperty("computed", instruction.getFlowType().isComputed());
            emit("instruction", row);
            instructions++;
            instructionBytes += instruction.getLength();
        }
        require(instructions == listing.getNumInstructions(), "Instruction iterator count differs");
        long dataCount = 0;
        long dataBytes = 0;
        var dataItems = listing.getDefinedData(true);
        while (dataItems.hasNext()) {
            Data data = dataItems.next();
            JsonObject row = new JsonObject();
            address(row, "address", data.getAddress());
            row.addProperty("length", data.getLength());
            row.addProperty("type", typeName(data.getDataType()));
            emit("data", row);
            dataCount++;
            dataBytes += data.getLength();
        }
        require(dataCount == listing.getNumDefinedData(), "Data iterator count differs");
        result.addProperty("instruction_bytes", instructionBytes);
        result.addProperty("defined_data_bytes", dataBytes);
    }

    private void references() throws Exception {
        var manager = currentProgram.getReferenceManager();
        var listing = currentProgram.getListing();
        var sources = manager.getReferenceSourceIterator(currentProgram.getMemory(), true);
        while (sources.hasNext()) {
            Address source = sources.next();
            String sourceKind = listing.getInstructionContaining(source) != null ? "instruction"
                : listing.getDefinedDataContaining(source) != null ? "defined_data" : "undefined_memory";
            for (Reference reference : manager.getReferencesFrom(source)) {
                JsonObject edge = new JsonObject();
                address(edge, "source", source);
                address(edge, "target", reference.getToAddress());
                edge.addProperty("source_kind", sourceKind);
                edge.addProperty("reference_type", reference.getReferenceType().toString());
                edge.addProperty("operand", reference.getOperandIndex());
                emit("reference", edge);
            }
        }
    }

    private void symbols() throws Exception {
        var iterator = currentProgram.getSymbolTable().getAllSymbols(true);
        while (iterator.hasNext()) {
            var symbol = iterator.next();
            JsonObject row = new JsonObject();
            address(row, "address", symbol.getAddress());
            row.addProperty("name", text(symbol.getName()));
            row.addProperty("symbol_type", symbol.getSymbolType().toString());
            row.addProperty("source", symbol.getSource().toString());
            row.addProperty("dynamic", symbol.isDynamic());
            emit("symbol", row);
        }
    }

    @Override
    public void run() throws Exception {
        wxCheck();
        String[] args = getScriptArgs();
        require(args.length == 2 && List.of("select", "inspect").contains(args[0]), "Read-only inventory modes only");
        byte[] bytes = Files.readAllBytes(Path.of("/input/request.json"));
        require(bytes.length <= 1024 * 1024 && hash(bytes).equals(args[1]), "Inventory request identity differs");
        JsonObject request = JsonParser.parseString(new String(bytes, StandardCharsets.UTF_8)).getAsJsonObject();
        String name = currentProgram.getName();
        JsonObject batch = request.getAsJsonObject("batch_requests");
        require(batch != null, "Inventory requires explicit module batch");
        if (!batch.has(name)) {
            require(args[0].equals("select"), "Unrequested inventory program");
            setHeadlessContinuationOption(HeadlessContinuationOption.ABORT);
            return;
        }
        if (args[0].equals("select")) return;
        JsonObject module = batch.getAsJsonObject(name).getAsJsonObject("module");
        require(name.equals(module.get("name").getAsString()), "Wrong program identity");
        require(currentProgram.getImageBase().getOffset() == module.get("image_base").getAsLong(), "Wrong image base");
        require(currentProgram.getLanguageID().toString().equals("x86:LE:64:default")
                && currentProgram.getCompilerSpec().getCompilerSpecID().toString().equals("windows"), "Wrong processor/compiler");
        originalBytes(module);
        try (var existing = Files.walk(Path.of("/output"))) {
            for (Path path : existing.filter(Files::isRegularFile).toList()) startingBytes += Files.size(path);
        }
        output = Path.of("/output", name);
        Files.createDirectory(output);
        JsonObject result = new JsonObject();
        try {
            functions();
            types();
            listing(result);
            references();
            symbols();
        } finally {
            if (writer != null) writer.close();
        }
        JsonArray blocks = new JsonArray();
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            JsonObject item = new JsonObject();
            item.addProperty("name", text(block.getName()));
            address(item, "begin", block.getStart());
            item.addProperty("bytes", block.getSize());
            item.addProperty("initialized", block.isInitialized());
            item.addProperty("read", block.isRead());
            item.addProperty("write", block.isWrite());
            item.addProperty("execute", block.isExecute());
            blocks.add(item);
        }
        result.add("memory_blocks", blocks);
        result.addProperty("schema", 1);
        result.addProperty("module", name);
        result.addProperty("input_sha256", module.get("sha256").getAsString());
        result.addProperty("request_sha256", args[1]);
        result.add("record_counts", new Gson().toJsonTree(counts));
        result.add("shards", files);
        result.addProperty("rows", rows);
        result.addProperty("record_bytes", recordBytes);
        result.addProperty("database_annotations_semantics_verified", false);
        result.addProperty("full_autoanalysis_run", false);
        result.addProperty("database_inventory_complete", true);
        result.addProperty("mapped_reference_sources_enumerated", true);
        result.addProperty("nonmemory_reference_sources_verified", false);
        result.addProperty("target_code_executed", false);
        wxCheck();
        result.addProperty("no_wx_maps", true);
        Files.writeString(output.resolve("report.json"), result.toString() + "\n", StandardCharsets.UTF_8,
                          StandardOpenOption.CREATE_NEW);
    }
}
