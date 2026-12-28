// REA Workbench Ghidra headless export script.
// Run through analyzeHeadless:
//   analyzeHeadless <projDir> REA -import <target> -scriptPath providers/ghidra/ghidra_scripts \
//     -postScript ReaExport.java <request.json> <response.json> -deleteProject
//
// Request JSON:  {"command":"overview|function|decompile|instructions|xrefs|search", "query":"..." }
// Response JSON: {"ok":true,"command":"...", "data":{...}} or {"ok":false,"error":{"code":"...","message":"..."}}
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class ReaExport extends GhidraScript {
    private final Gson gson = new GsonBuilder().disableHtmlEscaping().create();
    private FunctionManager fm;
    private Listing listing;
    private ReferenceManager refs;
    private SymbolTable symbols;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            println("ReaExport: expected <request.json> <response.json>");
            return;
        }
        String reqPath = args[0];
        String respPath = args[1];
        JsonObject response = new JsonObject();
        try {
            String text = Files.readString(Paths.get(reqPath), StandardCharsets.UTF_8);
            JsonObject request = JsonParser.parseString(text).getAsJsonObject();
            String command = getString(request, "command", "overview");
            String query = getString(request, "query", "");
            fm = currentProgram.getFunctionManager();
            listing = currentProgram.getListing();
            refs = currentProgram.getReferenceManager();
            symbols = currentProgram.getSymbolTable();

            JsonObject data;
            switch (command) {
                case "overview": data = overview(); break;
                case "function": data = functionCommand(query, true); break;
                case "decompile": data = functionCommand(query, false); break;
                case "instructions": data = instructionsCommand(query); break;
                case "xrefs": data = xrefsCommand(query); break;
                case "search": data = searchCommand(query); break;
                default: throw new ReaError("invalid_request", "Unknown Ghidra command: " + command);
            }
            response.addProperty("ok", true);
            response.addProperty("command", command);
            response.add("data", data);
        } catch (ReaError e) {
            response.addProperty("ok", false);
            JsonObject err = new JsonObject();
            err.addProperty("code", e.code);
            err.addProperty("message", e.getMessage());
            response.add("error", err);
        } catch (Throwable t) {
            response.addProperty("ok", false);
            JsonObject err = new JsonObject();
            err.addProperty("code", "provider_failed");
            err.addProperty("message", t.getClass().getSimpleName() + ": " + String.valueOf(t.getMessage()));
            response.add("error", err);
        }
        Files.writeString(Paths.get(respPath), gson.toJson(response), StandardCharsets.UTF_8);
    }

    private static class ReaError extends Exception {
        final String code;
        ReaError(String code, String message) { super(message); this.code = code; }
    }

    private static String getString(JsonObject obj, String key, String fallback) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) return fallback;
        return obj.get(key).getAsString();
    }

    private String hexBytes(byte[] bytes) {
        if (bytes == null) return "";
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b & 0xff));
        return sb.toString();
    }

    private String stringValue(Data d) {
        if (d == null) return null;
        try {
            Object v = d.getValue();
            if (v instanceof String) return (String) v;
            if (v instanceof char[]) return new String((char[]) v);
            if (v instanceof byte[]) return new String((byte[]) v, StandardCharsets.UTF_8);
        } catch (Throwable ignored) { }
        return null;
    }

    private JsonArray calledFunctions(Function f) {
        JsonArray arr = new JsonArray();
        try {
            for (Function callee : f.getCalledFunctions(monitor)) {
                JsonObject o = new JsonObject();
                o.addProperty("name", callee.getName());
                o.addProperty("address", callee.getEntryPoint().toString());
                if (callee.isExternal()) o.addProperty("external", true);
                arr.add(o);
            }
        } catch (Throwable ignored) { }
        return arr;
    }

    private List<String> callers(Function f) {
        List<String> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (Reference r : refs.getReferencesTo(f.getEntryPoint())) {
            if (!r.getReferenceType().isCall()) continue;
            Function caller = fm.getFunctionContaining(r.getFromAddress());
            String name = caller != null ? caller.getName() : r.getFromAddress().toString();
            if (seen.add(name)) out.add(name);
        }
        return out;
    }

    private JsonArray stringReferences(Function f) {
        JsonArray arr = new JsonArray();
        Set<String> seen = new HashSet<>();
        InstructionIterator it = listing.getInstructions(f.getBody(), true);
        while (it.hasNext()) {
            Instruction ins = it.next();
            for (Reference r : refs.getReferencesFrom(ins.getAddress())) {
                Data d = listing.getDataAt(r.getToAddress());
                String s = stringValue(d);
                if (s != null && seen.add(r.getToAddress().toString() + "|" + s)) {
                    JsonObject o = new JsonObject();
                    o.addProperty("address", r.getToAddress().toString());
                    o.addProperty("value", s);
                    o.addProperty("from", ins.getAddress().toString());
                    arr.add(o);
                }
            }
        }
        return arr;
    }

    private String decompile(Function f) {
        DecompInterface ifc = new DecompInterface();
        try {
            ifc.toggleCCode(true);
            ifc.toggleSyntaxTree(true);
            ifc.openProgram(currentProgram);
            DecompileResults res = ifc.decompileFunction(f, 60, monitor);
            if (res == null) return null;
            if (res.decompileCompleted() && res.getDecompiledFunction() != null) {
                String c = res.getDecompiledFunction().getC();
                if (c != null && !c.isEmpty()) return c;
            }
            String err = res.getErrorMessage();
            if (err != null && !err.isEmpty()) return "/* decompile failed: " + err + " */";
            return null;
        } catch (Throwable t) {
            return "/* decompile failed: " + t.getMessage() + " */";
        } finally {
            try { ifc.dispose(); } catch (Throwable ignored) { }
        }
    }

    private Function resolveFunction(String query) throws ReaError {
        String q = query == null ? "" : query.trim();
        if (q.isEmpty()) throw new ReaError("invalid_request", "Missing function name or 0x address");
        if (q.startsWith("0x") || q.startsWith("0X")) {
            try {
                long off = Long.parseUnsignedLong(q.substring(2), 16);
                AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
                Address addr = space.getAddress(off);
                Function f = fm.getFunctionContaining(addr);
                if (f == null) f = fm.getFunctionAt(addr);
                if (f != null) return f;
            } catch (Throwable ignored) { }
        }
        String lower = q.toLowerCase();
        Function exact = null, partial = null;
        FunctionIterator it = fm.getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            String name = f.getName().toLowerCase();
            if (name.equals(lower) || name.equals("_" + lower) || name.endsWith("." + lower)) { exact = f; break; }
            if (partial == null && name.contains(lower)) partial = f;
        }
        if (exact != null) return exact;
        if (partial != null) return partial;
        throw new ReaError("not_found", "Function not found: " + q);
    }

    private JsonObject functionInfo(Function f, boolean includeCalls) {
        JsonObject o = new JsonObject();
        o.addProperty("name", f.getName());
        o.addProperty("address", f.getEntryPoint().toString());
        o.addProperty("size", f.getBody().getNumAddresses());
        o.addProperty("external", f.isExternal());
        o.addProperty("thunk", f.isThunk());
        o.addProperty("namespace", f.getParentNamespace() != null ? f.getParentNamespace().getName(true) : null);
        if (includeCalls) o.add("calls", calledFunctions(f));
        return o;
    }

    private JsonObject overview() {
        JsonObject data = new JsonObject();
        data.addProperty("program", currentProgram.getName());
        data.addProperty("language", currentProgram.getLanguageID().toString());
        data.addProperty("compiler", currentProgram.getCompilerSpec().getCompilerSpecID().toString());
        data.addProperty("image_base", currentProgram.getImageBase().toString());
        data.addProperty("executable_format", currentProgram.getExecutableFormat());
        try { data.addProperty("executable_path", currentProgram.getExecutablePath()); } catch (Throwable ignored) { }
        String entryPoint = null;
        try {
            java.util.Iterator<Address> entryIt = currentProgram.getSymbolTable().getExternalEntryPointIterator();
            if (entryIt.hasNext()) entryPoint = entryIt.next().toString();
        } catch (Throwable ignored) { }
        data.addProperty("entry_point", entryPoint);

        JsonArray functions = new JsonArray();
        int total = 0;
        FunctionIterator it = fm.getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            total++;
            if (functions.size() < 5000) functions.add(functionInfo(f, false));
        }
        data.addProperty("function_count", total);
        data.addProperty("functions_truncated", total > 5000);
        data.add("functions", functions);

        JsonArray imports = new JsonArray();
        try {
            SymbolIterator sit = symbols.getExternalSymbols();
            while (sit.hasNext() && imports.size() < 2000) {
                Symbol s = sit.next();
                JsonObject o = new JsonObject();
                o.addProperty("name", s.getName());
                try { o.addProperty("namespace", s.getParentNamespace().getName(true)); } catch (Throwable ignored) { }
                o.addProperty("type", s.getSymbolType().toString());
                imports.add(o);
            }
        } catch (Throwable ignored) { }
        data.add("imports", imports);

        JsonArray blocks = new JsonArray();
        Memory mem = currentProgram.getMemory();
        for (MemoryBlock b : mem.getBlocks()) {
            JsonObject o = new JsonObject();
            o.addProperty("name", b.getName());
            o.addProperty("start", b.getStart().toString());
            o.addProperty("end", b.getEnd().toString());
            o.addProperty("size", b.getSize());
            try { o.addProperty("executable", b.isExecute()); o.addProperty("writeable", b.isWrite()); o.addProperty("initialized", b.isInitialized()); } catch (Throwable ignored) { }
            blocks.add(o);
        }
        data.add("memory_blocks", blocks);
        data.addProperty("decompiler", "ghidra DecompInterface");
        return data;
    }

    private JsonObject functionCommand(String query, boolean includeCalls) throws ReaError {
        Function f = resolveFunction(query);
        JsonObject data = functionInfo(f, true);
        JsonArray callers = new JsonArray();
        for (String c : callers(f)) callers.add(c);
        data.add("callers", callers);
        data.add("string_references", stringReferences(f));
        JsonObject pseudocode = new JsonObject();
        String text = decompile(f);
        data.addProperty("pseudocode", text);
        JsonArray instructions = new JsonArray();
        InstructionIterator iit = listing.getInstructions(f.getBody(), true);
        int count = 0;
        while (iit.hasNext() && count < 5000) {
            Instruction ins = iit.next();
            JsonObject o = new JsonObject();
            o.addProperty("address", ins.getAddress().toString());
            try { o.addProperty("bytes", hexBytes(ins.getBytes())); } catch (Throwable ignored) { o.addProperty("bytes", ""); }
            o.addProperty("mnemonic", ins.getMnemonicString());
            o.addProperty("operands", formatOperands(ins));
            try {
                String cmt = ins.getComment(CodeUnit.EOL_COMMENT);
                if (cmt != null && !cmt.isEmpty()) o.addProperty("comment", cmt);
            } catch (Throwable ignored) { }
            instructions.add(o);
            count++;
        }
        data.addProperty("instruction_count", count);
        if (includeCalls) data.add("instructions", instructions);
        return data;
    }

    private String formatOperands(Instruction ins) {
        StringBuilder sb = new StringBuilder();
        try {
            int n = ins.getNumOperands();
            for (int i = 0; i < n; i++) {
                if (i > 0) sb.append(", ");
                String s = ins.getDefaultOperandRepresentation(i);
                if (s != null) sb.append(s);
            }
        } catch (Throwable ignored) { }
        return sb.toString();
    }

    private JsonObject instructionsCommand(String query) throws ReaError {
        Function f = resolveFunction(query);
        JsonObject data = functionInfo(f, false);
        JsonArray instructions = new JsonArray();
        InstructionIterator iit = listing.getInstructions(f.getBody(), true);
        while (iit.hasNext()) {
            Instruction ins = iit.next();
            JsonObject o = new JsonObject();
            o.addProperty("address", ins.getAddress().toString());
            try { o.addProperty("bytes", hexBytes(ins.getBytes())); } catch (Throwable ignored) { o.addProperty("bytes", ""); }
            o.addProperty("mnemonic", ins.getMnemonicString());
            o.addProperty("operands", formatOperands(ins));
            try {
                String cmt = ins.getComment(CodeUnit.EOL_COMMENT);
                if (cmt != null && !cmt.isEmpty()) o.addProperty("comment", cmt);
            } catch (Throwable ignored) { }
            instructions.add(o);
        }
        data.add("instructions", instructions);
        data.addProperty("instruction_count", instructions.size());
        return data;
    }

    private JsonArray refsTo(Address target) {
        JsonArray arr = new JsonArray();
        Set<String> seen = new HashSet<>();
        for (Reference r : refs.getReferencesTo(target)) {
            JsonObject o = new JsonObject();
            o.addProperty("from", r.getFromAddress().toString());
            o.addProperty("to", r.getToAddress().toString());
            o.addProperty("type", r.getReferenceType().toString());
            o.addProperty("is_call", r.getReferenceType().isCall());
            Function fromFn = fm.getFunctionContaining(r.getFromAddress());
            if (fromFn != null) o.addProperty("function", fromFn.getName());
            String key = o.toString();
            if (seen.add(key)) arr.add(o);
        }
        return arr;
    }

    private JsonObject xrefsCommand(String query) throws ReaError {
        String q = query == null ? "" : query.trim();
        JsonObject data = new JsonObject();
        data.addProperty("query", q);
        Function f = null;
        try { f = resolveFunction(q); } catch (ReaError ignored) { }
        if (f != null) {
            JsonObject fi = functionInfo(f, true);
            data.add("function", fi);
            JsonArray callers = new JsonArray();
            for (String c : callers(f)) callers.add(c);
            data.add("callers", callers);
            data.add("references_to_entry", refsTo(f.getEntryPoint()));
            data.add("string_references", stringReferences(f));
            return data;
        }
        if (q.startsWith("0x") || q.startsWith("0X")) {
            try {
                long off = Long.parseUnsignedLong(q.substring(2), 16);
                Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(off);
                data.add("references_to", refsTo(addr));
            } catch (Throwable t) { throw new ReaError("invalid_request", "Invalid address: " + q); }
            return data;
        }
        // search defined string data for the query and collect references to it
        JsonArray strings = new JsonArray();
        DataIterator dit = listing.getDefinedData(true);
        int checked = 0;
        while (dit.hasNext() && strings.size() < 60 && checked < 500000) {
            Data d = dit.next();
            checked++;
            String s = stringValue(d);
            if (s != null && s.toLowerCase().contains(q.toLowerCase())) {
                JsonObject o = new JsonObject();
                o.addProperty("address", d.getAddress().toString());
                o.addProperty("value", s);
                o.add("references", refsTo(d.getAddress()));
                strings.add(o);
            }
        }
        data.add("matching_strings", strings);
        if (strings.size() == 0) throw new ReaError("not_found", "No function, address or string matched: " + q);
        return data;
    }

    private JsonObject searchCommand(String query) throws ReaError {
        String q = query == null ? "" : query.trim();
        if (q.isEmpty()) throw new ReaError("invalid_request", "Missing search query");
        String lower = q.toLowerCase();
        JsonObject data = new JsonObject();
        data.addProperty("query", q);
        JsonArray functions = new JsonArray();
        FunctionIterator fit = fm.getFunctions(true);
        while (fit.hasNext() && functions.size() < 200) {
            Function f = fit.next();
            if (f.getName().toLowerCase().contains(lower)) functions.add(functionInfo(f, false));
        }
        data.add("functions", functions);

        JsonArray imports = new JsonArray();
        try {
            SymbolIterator sit = symbols.getExternalSymbols();
            while (sit.hasNext() && imports.size() < 200) {
                Symbol s = sit.next();
                if (s.getName().toLowerCase().contains(lower)) {
                    JsonObject o = new JsonObject();
                    o.addProperty("name", s.getName());
                    try { o.addProperty("namespace", s.getParentNamespace().getName(true)); } catch (Throwable ignored) { }
                    imports.add(o);
                }
            }
        } catch (Throwable ignored) { }
        data.add("imports", imports);

        JsonArray strings = new JsonArray();
        DataIterator dit = listing.getDefinedData(true);
        int checked = 0;
        while (dit.hasNext() && strings.size() < 100 && checked < 500000) {
            Data d = dit.next();
            checked++;
            String s = stringValue(d);
            if (s != null && s.toLowerCase().contains(lower)) {
                JsonObject o = new JsonObject();
                o.addProperty("address", d.getAddress().toString());
                o.addProperty("value", s);
                strings.add(o);
            }
        }
        data.add("strings", strings);
        return data;
    }
}
