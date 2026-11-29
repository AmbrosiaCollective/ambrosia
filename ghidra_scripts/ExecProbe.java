// Authored launch-only fixture. No binary input, debugger or game entrypoint.
import java.util.concurrent.TimeUnit;

class ExecProbe {
    public static void main(String[] arguments) throws Exception {
        Process process = new ProcessBuilder(
                "/ghidra/Ghidra/Features/Decompiler/os/linux_x86_64/decompile").start();
        process.getOutputStream().close();
        if (!process.waitFor(3, TimeUnit.SECONDS)) {
            process.destroyForcibly().waitFor();
        }
        System.out.println("{\"fixed_native_launch\":true,\"game_input_used\":false}");
    }
}
