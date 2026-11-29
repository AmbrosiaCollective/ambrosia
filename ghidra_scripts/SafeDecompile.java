// Export one bounded target to private output. Never execute imported code.
// @category Ambrosia.Decompilation
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.ReferenceIterator;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

public class SafeDecompile extends GhidraScript {
    private void checkMemoryProtections() throws Exception {
        for (String line : Files.readAllLines(Path.of("/proc/self/maps"))) {
            String permissions = line.split("\\s+")[1];
            if (permissions.contains("w") && permissions.contains("x")) {
                throw new IllegalStateException("Writable executable mapping detected");
            }
        }
    }

    @Override
    public void run() throws Exception {
        checkMemoryProtections();
        String[] arguments = getScriptArgs();
        if (arguments.length != 3 && arguments.length != 4) {
            throw new IllegalArgumentException("Expected output directory, RVA and size");
        }
        Path output = Path.of(arguments[0]);
        long rva = Long.parseLong(arguments[1]);
        long size = Long.parseLong(arguments[2]);
        if (rva < 0 || rva >= (1L << 32) || size < 1 || size > 4096) {
            throw new IllegalArgumentException("Target exceeds bounded domain");
        }
        Address start = currentProgram.getImageBase().add(rva);
        if (arguments.length == 4) {
            start = currentProgram.getAddressFactory().getDefaultAddressSpace()
                    .getAddress(Long.parseUnsignedLong(arguments[3]));
        }
        Address end = start.add(size - 1);
        if (!currentProgram.getMemory().contains(start, end)) {
            throw new IllegalStateException("Target is outside mapped input");
        }
        Function function = getFunctionAt(start);
        Address cursor = start;
        while (cursor.compareTo(end) <= 0) {
            Instruction instruction = getInstructionAt(cursor);
            if (instruction == null) {
                disassemble(cursor);
                instruction = getInstructionAt(cursor);
            }
            if (instruction == null || instruction.getMaxAddress().compareTo(end) > 0
                    || instruction.getFlowType().isCall() || instruction.getFlowType().isJump()) {
                throw new IllegalStateException("Instruction flow exceeds the reviewed leaf domain");
            }
            boolean last = instruction.getMaxAddress().equals(end);
            if (instruction.getFlowType().isTerminal() != last
                    || (last && !instruction.getMnemonicString().equalsIgnoreCase("RET"))) {
                throw new IllegalStateException("Reviewed range does not end at a single return");
            }
            cursor = instruction.getMaxAddress().add(1);
        }
        if (function == null) {
            function = createFunction(start, null);
        }
        if (function != null && function.getEntryPoint().equals(start)) {
            // PE loading can create a one-address placeholder before analysis.
            // Extend it only after independently checking every instruction.
            function.setBody(new AddressSet(start, end));
        }
        if (function == null || !function.getEntryPoint().equals(start)
                || !function.getBody().getMinAddress().equals(start)
                || !function.getBody().getMaxAddress().equals(end)
                || function.getBody().getNumAddresses() != size) {
            throw new IllegalStateException("Ghidra function boundary differs from reviewed range");
        }
        DecompInterface decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("Decompiler initialization failed: " + decompiler.getLastMessage());
            }
            DecompileResults result = decompiler.decompileFunction(function, 30, monitor);
            if (!result.decompileCompleted() || result.getDecompiledFunction() == null) {
                throw new IllegalStateException("Decompiler did not complete");
            }
            String code = result.getDecompiledFunction().getC();
            if (code.getBytes(StandardCharsets.UTF_8).length > 65536) {
                throw new IllegalStateException("Decompiler output exceeds target bound");
            }
            Files.writeString(output.resolve("decompiled.c"), code, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE_NEW);
            StringBuilder callers = new StringBuilder("from\ttype\n");
            ReferenceIterator references = currentProgram.getReferenceManager().getReferencesTo(start);
            int count = 0;
            while (references.hasNext() && count < 256) {
                monitor.checkCancelled();
                var reference = references.next();
                callers.append(reference.getFromAddress()).append('\t')
                        .append(reference.getReferenceType()).append('\n');
                count++;
            }
            Files.writeString(output.resolve("references.tsv"), callers.toString(),
                    StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW);
            checkMemoryProtections();
            String receipt = "{\"completed\":true,\"function_bytes\":" + size
                    + ",\"reference_count\":" + count
                    + ",\"reference_scan_complete\":false,\"game_code_executed\":false,\"no_wx_maps\":true}\n";
            Files.writeString(output.resolve("decompile.json"), receipt,
                    StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW);
        } finally {
            decompiler.dispose();
        }
    }
}
