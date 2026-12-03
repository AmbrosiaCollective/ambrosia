// Persistent whole-module inspection and fixture qualification. Never execute input code.
// @category Ambrosia.Decompilation
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.IntegerDataType;
import ghidra.program.model.data.LongLongDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.ParameterImpl;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import java.io.BufferedWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

public class WholeModule extends HeadlessScript {
    private Path output = Path.of("/output");
    private static final long INVENTORY_LIMIT = 64L * 1024 * 1024;

    private void require(boolean value, String reason) {
        if (!value) {
            throw new IllegalStateException(reason);
        }
    }

    private JsonArray array(JsonObject object, String key) {
        return object.has(key) ? object.getAsJsonArray(key) : new JsonArray();
    }

    private String hash(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    private void checkMemoryProtections() throws Exception {
        for (String line : Files.readAllLines(Path.of("/proc/self/maps"))) {
            String permissions = line.split("\\s+")[1];
            require(!(permissions.contains("w") && permissions.contains("x")), "Writable executable mapping");
        }
    }

    private Address address(long rva) {
        return currentProgram.getImageBase().add(rva);
    }

    private Address symbolAddress(String name) {
        List<Symbol> matches = currentProgram.getSymbolTable().getGlobalSymbols(name);
        require(matches.size() == 1, "Missing or ambiguous expected function/symbol: " + name);
        return matches.get(0).getAddress();
    }

    private Function function(String name) {
        Function result = getFunctionAt(symbolAddress(name));
        require(result != null, "Expected function has no analyzed body: " + name);
        return result;
    }

    private DataType type(String name) {
        switch (name) {
            case "int": return IntegerDataType.dataType;
            case "longlong": return LongLongDataType.dataType;
            case "void*": return new PointerDataType(VoidDataType.dataType, currentProgram.getDataTypeManager());
            default: throw new IllegalArgumentException("Unsupported fixture type contract");
        }
    }

    private void prepare(JsonObject request) throws Exception {
        var externals = currentProgram.getExternalManager();
        JsonObject providers = request.getAsJsonObject("providers");
        for (String library : externals.getExternalLibraryNames()) {
            String key = library.toLowerCase(java.util.Locale.ROOT);
            if (providers.has(key)) {
                String target = "/" + providers.get(key).getAsString();
                if (!target.equals(externals.getExternalLibraryPath(library))) {
                    externals.setExternalPath(library, target, true);
                }
            }
        }
        for (JsonElement element : array(request, "define_prototypes")) {
            JsonObject definition = element.getAsJsonObject();
            Function target = function(definition.get("name").getAsString());
            target.setReturnType(type(definition.get("return_type").getAsString()), SourceType.USER_DEFINED);
            List<Parameter> parameters = new ArrayList<>();
            int index = 0;
            for (JsonElement parameter : definition.getAsJsonArray("parameters")) {
                parameters.add(new ParameterImpl("argument_" + index++, type(parameter.getAsString()), currentProgram));
            }
            target.replaceParameters(parameters, Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                                     true, SourceType.USER_DEFINED);
        }
    }

    private JsonArray checkFileBytes(JsonObject module) throws Exception {
        List<FileBytes> files = currentProgram.getMemory().getAllFileBytes();
        require(files.size() == 1, "Original file-byte context is missing or ambiguous");
        JsonArray result = new JsonArray();
        for (FileBytes file : files) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[65536];
            long cursor = 0;
            while (cursor < file.getSize()) {
                monitor.checkCancelled();
                int wanted = (int) Math.min(buffer.length, file.getSize() - cursor);
                int count = file.getOriginalBytes(cursor, buffer, 0, wanted);
                require(count == wanted, "Short original-file read from database");
                digest.update(buffer, 0, count);
                cursor += count;
            }
            String actual = HexFormat.of().formatHex(digest.digest());
            require(file.getSize() == module.get("bytes").getAsLong()
                    && actual.equals(module.get("sha256").getAsString()), "Saved original file bytes differ");
            JsonObject item = new JsonObject();
            item.addProperty("filename", file.getFilename());
            item.addProperty("bytes", file.getSize());
            item.addProperty("sha256", actual);
            result.add(item);
        }
        return result;
    }

    private void checkExpectations(JsonObject request, boolean imported) throws Exception {
        JsonObject module = request.getAsJsonObject("module");
        require(currentProgram.getImageBase().getOffset() == module.get("image_base").getAsBigInteger().longValue(),
                "Image base differs from independent PE inventory");
        for (JsonElement element : array(module, "sections")) {
            JsonObject section = element.getAsJsonObject();
            long size = section.get("virtual_bytes").getAsLong();
            if (size == 0) {
                size = section.get("raw_bytes").getAsLong();
            }
            if (size != 0) {
                Address first = address(section.get("rva").getAsLong());
                require(currentProgram.getMemory().contains(first, first.add(size - 1)), "Missing mapped section context");
            }
        }
        for (JsonElement element : array(request, "expect_functions")) {
            JsonObject expected = element.getAsJsonObject();
            Address actual = symbolAddress(expected.get("name").getAsString());
            require(actual.equals(address(expected.get("rva").getAsLong())), "Expected function address differs");
            if (!imported) {
                function(expected.get("name").getAsString());
            }
        }
        for (JsonElement element : array(request, "expect_data")) {
            JsonObject expected = element.getAsJsonObject();
            byte[] wanted = HexFormat.of().parseHex(expected.get("hex").getAsString());
            require(wanted.length > 0 && wanted.length <= 4096, "Expected data exceeds bound");
            byte[] actual = new byte[wanted.length];
            int count = currentProgram.getMemory().getBytes(address(expected.get("rva").getAsLong()), actual);
            require(count == actual.length && java.util.Arrays.equals(wanted, actual), "Expected initialized data differs");
        }
        if (!imported) {
            for (JsonElement element : array(request, "expect_prototypes")) {
                JsonObject expected = element.getAsJsonObject();
                Function target = function(expected.get("name").getAsString());
                require(target.getReturnType().isEquivalent(type(expected.get("return_type").getAsString())),
                        "Expected return type differs");
                JsonArray parameters = expected.getAsJsonArray("parameters");
                require(target.getParameterCount() == parameters.size(), "Expected parameter count differs");
                for (int index = 0; index < parameters.size(); index++) {
                    require(target.getParameter(index).getDataType().isEquivalent(type(parameters.get(index).getAsString())),
                            "Expected parameter type differs");
                }
            }
        }
    }

    private String clean(String value) {
        return value.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ');
    }

    private long writeFunctions() throws Exception {
        long count = 0;
        long bytes = 0;
        try (BufferedWriter writer = Files.newBufferedWriter(output.resolve("functions.tsv"), StandardCharsets.UTF_8,
                StandardOpenOption.CREATE_NEW)) {
            writer.write("entry\tname\tbody_addresses\tsignature\n");
            var functions = currentProgram.getFunctionManager().getFunctions(true);
            while (functions.hasNext()) {
                monitor.checkCancelled();
                Function function = functions.next();
                String line = function.getEntryPoint() + "\t" + clean(function.getName()) + "\t"
                    + function.getBody().getNumAddresses() + "\t" + clean(function.getPrototypeString(false, true)) + "\n";
                bytes += line.getBytes(StandardCharsets.UTF_8).length;
                require(++count <= 1000000 && bytes <= INVENTORY_LIMIT, "Function inventory export exceeds bound");
                writer.write(line);
            }
        }
        return count;
    }

    private void addAnalysisEvidence(JsonObject result) throws Exception {
        JsonObject options = new JsonObject();
        var sorted = new java.util.TreeMap<>(getCurrentAnalysisOptionsAndValues(currentProgram));
        require(sorted.size() <= 4096, "Analysis settings exceed bound");
        for (var entry : sorted.entrySet()) {
            options.addProperty(entry.getKey(), entry.getValue());
        }
        byte[] serialized = options.toString().getBytes(StandardCharsets.UTF_8);
        require(serialized.length <= 1024 * 1024, "Analysis settings export exceeds bound");
        result.add("analysis_settings", options);
        result.addProperty("analysis_settings_sha256", hash(serialized));
        JsonObject coverage = new JsonObject();
        var listing = currentProgram.getListing();
        coverage.addProperty("instructions", listing.getNumInstructions());
        coverage.addProperty("defined_data_items", listing.getNumDefinedData());
        coverage.addProperty("mapped_bytes", currentProgram.getMemory().getNumAddresses());
        coverage.addProperty("semantic_coverage_proven", false);
        result.add("coverage", coverage);
        JsonObject counts = new JsonObject();
        long total = 0;
        long bytes = 0;
        try (BufferedWriter writer = Files.newBufferedWriter(output.resolve("bookmarks.tsv"),
                StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW)) {
            writer.write("type\taddress\tcategory\tcomment\n");
            var bookmarks = currentProgram.getBookmarkManager().getBookmarksIterator();
            while (bookmarks.hasNext()) {
                monitor.checkCancelled();
                var bookmark = bookmarks.next();
                String kind = bookmark.getTypeString();
                counts.addProperty(kind, counts.has(kind) ? counts.get(kind).getAsLong() + 1 : 1);
                String line = clean(kind) + "\t" + bookmark.getAddress() + "\t"
                    + clean(bookmark.getCategory()) + "\t" + clean(bookmark.getComment()) + "\n";
                bytes += line.getBytes(StandardCharsets.UTF_8).length;
                require(++total <= 1000000 && bytes <= INVENTORY_LIMIT, "Bookmark export exceeds bound");
                writer.write(line);
            }
        }
        result.add("bookmark_counts", counts);
    }

    @Override
    public void run() throws Exception {
        checkMemoryProtections();
        String[] args = getScriptArgs();
        require(args.length == 2, "Expected fixed mode and request identity");
        String mode = args[0];
        require(List.of("prepare", "select", "import", "analyze", "inspect").contains(mode), "Invalid whole-module mode");
        byte[] requestBytes = Files.readAllBytes(Path.of("/input/request.json"));
        require(requestBytes.length <= 1024 * 1024 && hash(requestBytes).equals(args[1]), "Request identity differs");
        JsonObject request = JsonParser.parseString(new String(requestBytes, StandardCharsets.UTF_8)).getAsJsonObject();
        require(request.get("schema").getAsInt() == 1, "Unsupported request schema");
        require(currentProgram != null, "No imported program");
        if (request.has("batch_requests")) {
            JsonObject requests = request.getAsJsonObject("batch_requests");
            if (!requests.has(currentProgram.getName())) {
                require(mode.equals("prepare") || mode.equals("select"), "Unrequested program reached post-script");
                setHeadlessContinuationOption(HeadlessContinuationOption.ABORT);
                return;
            }
            request = requests.getAsJsonObject(currentProgram.getName());
            output = output.resolve(request.getAsJsonObject("module").get("name").getAsString());
            if (!mode.equals("prepare") && !mode.equals("select")) {
                Files.createDirectory(output);
            }
        }
        if (mode.equals("select")) {
            return;
        }
        require(currentProgram.getLanguageID().toString().equals("x86:LE:64:default"), "Wrong processor model");
        require(currentProgram.getCompilerSpec().getCompilerSpecID().toString().equals("windows"), "Wrong compiler model");
        if (mode.equals("prepare")) {
            prepare(request);
            return;
        }
        if (mode.equals("import")) {
            prepare(request);
        }
        JsonObject module = request.getAsJsonObject("module");
        require(currentProgram.getName().equals(module.get("name").getAsString()), "Unexpected program name");
        JsonArray originals = checkFileBytes(module);
        checkExpectations(request, mode.equals("import"));
        JsonObject result = new JsonObject();
        result.addProperty("schema", 1);
        result.addProperty("inspection_complete", true);
        result.addProperty("mode", mode);
        result.addProperty("request_sha256", args[1]);
        result.addProperty("input_sha256", module.get("sha256").getAsString());
        result.addProperty("program_path", currentProgram.getDomainFile() == null
            ? null : currentProgram.getDomainFile().getPathname());
        result.addProperty("language", currentProgram.getLanguageID().toString());
        result.addProperty("compiler", currentProgram.getCompilerSpec().getCompilerSpecID().toString());
        result.addProperty("analysis_requested", mode.equals("analyze"));
        result.addProperty("analysis_timed_out", mode.equals("analyze") && analysisTimeoutOccurred());
        result.add("original_files", originals);
        JsonArray blocks = new JsonArray();
        for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
            JsonObject item = new JsonObject();
            item.addProperty("name", block.getName());
            item.addProperty("start", block.getStart().toString());
            item.addProperty("bytes", block.getSize());
            item.addProperty("initialized", block.isInitialized());
            item.addProperty("read", block.isRead());
            item.addProperty("write", block.isWrite());
            item.addProperty("execute", block.isExecute());
            blocks.add(item);
        }
        result.add("memory", blocks);
        JsonArray links = new JsonArray();
        var externals = currentProgram.getExternalManager();
        for (String library : externals.getExternalLibraryNames()) {
            JsonObject link = new JsonObject();
            link.addProperty("library", library);
            String target = externals.getExternalLibraryPath(library);
            link.addProperty("program", target);
            boolean present = target != null && state.getProject() != null
                && state.getProject().getProjectData().getFile(target) != null;
            link.addProperty("target_present", present);
            if (request.get("require_provider_files").getAsBoolean()
                    && request.getAsJsonObject("providers").has(library.toLowerCase(java.util.Locale.ROOT))) {
                require(present, "Available dependency has no saved program context");
            }
            links.add(link);
        }
        result.add("external_programs", links);
        result.addProperty("function_count", writeFunctions());
        addAnalysisEvidence(result);
        JsonArray decompiled = new JsonArray();
        if (!mode.equals("import") && !array(request, "expect_functions").isEmpty()) {
            DecompInterface decompiler = new DecompInterface();
            try {
                require(decompiler.openProgram(currentProgram), "Decompiler could not open complete program");
                int index = 0;
                for (JsonElement element : array(request, "expect_functions")) {
                    require(index < 16, "Fixture decompilation exceeds bound");
                    String name = element.getAsJsonObject().get("name").getAsString();
                    DecompileResults value = decompiler.decompileFunction(function(name), 30, monitor);
                    require(value.decompileCompleted() && value.getDecompiledFunction() != null, "Fixture decompilation incomplete");
                    byte[] code = value.getDecompiledFunction().getC().getBytes(StandardCharsets.UTF_8);
                    require(code.length <= 65536, "Fixture C export exceeds bound");
                    String filename = "fixture-" + index++ + ".c";
                    Files.write(output.resolve(filename), code, StandardOpenOption.CREATE_NEW);
                    decompiled.add(filename);
                }
            } finally {
                decompiler.dispose();
            }
        }
        result.add("fixture_decompiled_files", decompiled);
        result.addProperty("recovery_complete", false);
        result.addProperty("target_code_executed", false);
        checkMemoryProtections();
        result.addProperty("no_wx_maps", true);
        if (request.get("qualification_pause").getAsBoolean()) {
            Files.writeString(output.resolve("qualification.pause"), "analysis checked; receipt pending\n",
                              StandardOpenOption.CREATE_NEW);
            Thread.sleep(10000);
        }
        Path temporary = output.resolve("report.pending.json");
        Files.writeString(temporary, new GsonBuilder().setPrettyPrinting().create().toJson(result) + "\n",
                          StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW);
        Files.move(temporary, output.resolve("report.json"), StandardCopyOption.ATOMIC_MOVE);
    }
}
