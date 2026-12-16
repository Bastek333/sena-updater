// Ghidra headless script for listing references to updater routines.
// @category Analysis
import java.io.PrintWriter;
import java.util.Map;
import java.util.TreeMap;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class UpdaterReferences extends GhidraScript {
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException("Expected report path and function addresses");
        }
        try (PrintWriter out = new PrintWriter(args[0], "UTF-8")) {
            for (int i = 1; i < args.length; i++) {
                Function root = getFunctionContaining(toAddr(args[i]));
                if (root == null) {
                    throw new IllegalArgumentException("No function at " + args[i]);
                }
                out.println("ROOT " + root.getName() + " @ " + root.getEntryPoint());
                Map<Address, Integer> counts = new TreeMap<>();
                ReferenceIterator refs = currentProgram.getReferenceManager()
                        .getReferencesTo(root.getEntryPoint());
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    Function caller = getFunctionContaining(ref.getFromAddress());
                    if (caller != null) {
                        Address entry = caller.getEntryPoint();
                        counts.put(entry, counts.getOrDefault(entry, 0) + 1);
                    }
                }
                for (Map.Entry<Address, Integer> count : counts.entrySet()) {
                    Function caller = getFunctionAt(count.getKey());
                    out.println("  CALLER " + caller.getName() + " @ " + count.getKey()
                            + " count=" + count.getValue() + " size=" + caller.getBody().getNumAddresses());
                }
            }
            if (out.checkError()) {
                throw new IllegalStateException("Failed to write reference report");
            }
        }
    }
}
