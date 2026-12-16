// Ghidra headless script for examining callers of updater functions.
// @category Analysis
import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class UpdaterCallers extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException("Expected report path and function addresses");
        }
        Map<Address, Function> targets = new TreeMap<>();
        List<Function> roots = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            Function function = getFunctionContaining(toAddr(args[i]));
            if (function == null) {
                throw new IllegalArgumentException("No function at " + args[i]);
            }
            roots.add(function);
        }
        try (PrintWriter out = new PrintWriter(args[0], "UTF-8")) {
            for (Function root : roots) {
                out.println("ROOT " + root.getName() + " @ " + root.getEntryPoint());
                ReferenceIterator refs = currentProgram.getReferenceManager()
                        .getReferencesTo(root.getEntryPoint());
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function caller = getFunctionContaining(ref.getFromAddress());
                    if (caller != null) {
                        out.println("  CALLER " + caller.getName() + " @ "
                                + caller.getEntryPoint() + " from " + ref.getFromAddress());
                        targets.put(caller.getEntryPoint(), caller);
                    }
                }
            }
            Address table = toAddr("008b8078");
            out.println("HID COMMAND TABLE");
            for (int i = 0; i < 26; i++) {
                out.printf("%02d command=%08x response-length=%d%n", i,
                        getInt(table.add(i * 8)), getInt(table.add(i * 8 + 4)));
            }
            out.println("TARGET COUNT " + targets.size());
            out.flush();
            DecompInterface decompiler = new DecompInterface();
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("Could not open program in decompiler");
            }
            try {
                for (Function function : targets.values()) {
                    if (monitor.isCancelled()) {
                        break;
                    }
                    out.println("\n=== FUNCTION " + function.getName() + " @ "
                            + function.getEntryPoint() + " ===");
                    DecompileResults result = decompiler.decompileFunction(function, 30, monitor);
                    if (result.decompileCompleted()) {
                        out.println(result.getDecompiledFunction().getC());
                    } else {
                        out.println("DECOMPILE ERROR: " + result.getErrorMessage());
                    }
                    out.flush();
                }
            } finally {
                decompiler.dispose();
            }
            if (out.checkError()) {
                throw new IllegalStateException("Failed to write decompiler report");
            }
        }
    }
}
