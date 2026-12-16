// Ghidra headless script for examining specific updater functions.
// @category Analysis
import java.io.PrintWriter;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class UpdaterFunctions extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException("Expected report path and function addresses");
        }
        DecompInterface decompiler = new DecompInterface();
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("Could not open program in decompiler");
        }
        try (PrintWriter out = new PrintWriter(args[0], "UTF-8")) {
            for (int i = 1; i < args.length; i++) {
                Function function = getFunctionContaining(toAddr(args[i]));
                if (function == null) {
                    throw new IllegalArgumentException("No function at " + args[i]);
                }
                out.println("\n=== FUNCTION " + function.getName() + " @ "
                        + function.getEntryPoint() + " ===");
                DecompileResults result = decompiler.decompileFunction(function, 30, monitor);
                if (result.decompileCompleted()) {
                    out.println(result.getDecompiledFunction().getC());
                } else {
                    out.println("DECOMPILE ERROR: " + result.getErrorMessage());
                }
            }
            if (out.checkError()) {
                throw new IllegalStateException("Failed to write decompiler report");
            }
        } finally {
            decompiler.dispose();
        }
    }
}
