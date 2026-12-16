// Ghidra headless script for examining updater instructions.
// @category Analysis
import java.io.PrintWriter;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;

public class UpdaterAssembly extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException("Expected report path and function addresses");
        }
        try (PrintWriter out = new PrintWriter(args[0], "UTF-8")) {
            for (int i = 1; i < args.length; i++) {
                Function function = getFunctionContaining(toAddr(args[i]));
                if (function == null) {
                    throw new IllegalArgumentException("No function at " + args[i]);
                }
                out.println("\n=== FUNCTION " + function.getName() + " @ "
                        + function.getEntryPoint() + " ===");
                InstructionIterator instructions =
                        currentProgram.getListing().getInstructions(function.getBody(), true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    out.println(instruction.getAddress() + " " + instruction);
                }
            }
            if (out.checkError()) {
                throw new IllegalStateException("Failed to write assembly report");
            }
        }
    }
}
