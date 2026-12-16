// Ghidra headless script for examining updater firmware paths.
// @category Analysis
import java.io.PrintWriter;
import java.util.ArrayDeque;
import java.util.HashSet;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;

public class UpdaterTrace extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("Expected report path");
        }
        String[] names = {
            "HidD_GetInputReport", "HidD_SetOutputReport",
            "StartDownload@DFUEngine", "StartManifest@DFUEngine",
            "StartReconfigure@DFUEngine", "GetCode@Result@DFUEngine"
        };
        Map<Address, Function> targets = new TreeMap<>();
        try (PrintWriter out = new PrintWriter(args[0], "UTF-8")) {
            SymbolIterator symbols = currentProgram.getSymbolTable().getAllSymbols(true);
            while (symbols.hasNext() && !monitor.isCancelled()) {
                Symbol symbol = symbols.next();
                boolean match = false;
                for (String name : names) {
                    if (symbol.getName().contains(name)) {
                        match = true;
                        break;
                    }
                }
                if (!match) {
                    continue;
                }
                out.println("SYMBOL " + symbol.getName() + " @ " + symbol.getAddress());
                ArrayDeque<Address> pending = new ArrayDeque<>();
                HashSet<Address> visited = new HashSet<>();
                pending.add(symbol.getAddress());
                while (!pending.isEmpty() && !monitor.isCancelled()) {
                    Address address = pending.remove();
                    if (!visited.add(address)) {
                        continue;
                    }
                    ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(address);
                    while (refs.hasNext()) {
                        Reference ref = refs.next();
                        Function function = getFunctionContaining(ref.getFromAddress());
                        if (function == null) {
                            continue;
                        }
                        out.println("  CALLER " + function.getName() + " @ " + function.getEntryPoint()
                                + " from " + ref.getFromAddress() + " thunk=" + function.isThunk());
                        if (function.isThunk()) {
                            pending.add(function.getEntryPoint());
                        } else {
                            targets.put(function.getEntryPoint(), function);
                        }
                    }
                }
            }
            Address crash = currentProgram.getImageBase().add(0x368bed);
            Function crashFunction = getFunctionContaining(crash);
            out.println("CRASH " + crash + " function=" + crashFunction);
            if (crashFunction != null) {
                targets.put(crashFunction.getEntryPoint(), crashFunction);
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
