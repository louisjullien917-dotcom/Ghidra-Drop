// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
// Décompile toutes les fonctions du programme courant et exporte :
//   <out>/functions.json  (liste + code C de chaque fonction)
//   <out>/decompiled.c    (tout le code concaténé)
//   <out>/meta.json       (infos sur le programme)
// Usage : -postScript ExportDecompiled.java <dossier de sortie> [timeout par fonction en secondes]
//@category Ghidra Drop

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Program;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;

public class ExportDecompiled extends GhidraScript {

    private static String esc(String s) {
        if (s == null) return "";
        StringBuilder b = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        return b.toString();
    }

    private static Writer open(File f) throws Exception {
        return new BufferedWriter(new OutputStreamWriter(new FileOutputStream(f), StandardCharsets.UTF_8), 1 << 16);
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            printerr("Dossier de sortie manquant");
            return;
        }
        File out = new File(args[0]);
        out.mkdirs();
        int timeout = 60;
        if (args.length > 1) {
            try { timeout = Integer.parseInt(args[1]); } catch (NumberFormatException e) { }
        }

        Program p = currentProgram;
        int total = p.getFunctionManager().getFunctionCount();

        // ---- meta.json
        try (Writer m = open(new File(out, "meta.json"))) {
            m.write("{");
            m.write("\"name\":\"" + esc(p.getName()) + "\",");
            m.write("\"format\":\"" + esc(p.getExecutableFormat()) + "\",");
            m.write("\"language\":\"" + esc(p.getLanguageID().getIdAsString()) + "\",");
            m.write("\"compiler\":\"" + esc(p.getCompilerSpec().getCompilerSpecID().getIdAsString()) + "\",");
            m.write("\"imageBase\":\"" + esc(p.getImageBase().toString()) + "\",");
            m.write("\"pointerSize\":" + p.getDefaultPointerSize() + ",");
            m.write("\"functionCount\":" + total + ",");
            m.write("\"symbolCount\":" + p.getSymbolTable().getNumSymbols());
            m.write("}");
        }

        DecompInterface ifc = new DecompInterface();
        ifc.setOptions(new DecompileOptions());
        if (!ifc.openProgram(p)) {
            printerr("Impossible d'ouvrir le programme dans le décompilateur : " + ifc.getLastMessage());
            return;
        }

        println("@@TOTAL " + total);
        int done = 0, ok = 0, failed = 0;
        boolean first = true;

        try (Writer json = open(new File(out, "functions.json"));
             Writer all = open(new File(out, "decompiled.c"))) {
            all.write("// Décompilé avec Ghidra — " + p.getName() + "\n");
            all.write("// Langage : " + p.getLanguageID() + " · Compilateur : " + p.getCompilerSpec().getCompilerSpecID() + "\n\n");
            json.write("[");

            FunctionIterator it = p.getFunctionManager().getFunctions(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Function f = it.next();
                done++;
                String code = "";
                String sig = "";
                boolean good = false;
                try {
                    if (!f.isExternal()) {
                        DecompileResults r = ifc.decompileFunction(f, timeout, monitor);
                        if (r != null && r.decompileCompleted() && r.getDecompiledFunction() != null) {
                            code = r.getDecompiledFunction().getC();
                            sig = r.getDecompiledFunction().getSignature();
                            good = true;
                        } else if (r != null) {
                            code = "/* Échec de la décompilation : " + r.getErrorMessage() + " */\n";
                        }
                    } else {
                        code = "/* Fonction externe (importée) : " + f.getName(true) + " */\n";
                    }
                } catch (Exception e) {
                    code = "/* Erreur : " + e.getMessage() + " */\n";
                }
                if (good) ok++; else if (!f.isExternal()) failed++;

                if (sig == null || sig.isEmpty()) sig = f.getPrototypeString(false, false);

                if (!first) json.write(",");
                first = false;
                json.write("\n{\"name\":\"" + esc(f.getName()) + "\"");
                json.write(",\"addr\":\"" + esc(f.getEntryPoint().toString()) + "\"");
                json.write(",\"size\":" + f.getBody().getNumAddresses());
                json.write(",\"sig\":\"" + esc(sig) + "\"");
                json.write(",\"ext\":" + f.isExternal());
                json.write(",\"thunk\":" + f.isThunk());
                json.write(",\"ok\":" + good);
                json.write(",\"code\":\"" + esc(code) + "\"}");

                if (!f.isExternal()) {
                    all.write("/* " + f.getName() + " @ " + f.getEntryPoint() + " */\n");
                    all.write(code);
                    all.write("\n");
                }
                if (done % 10 == 0 || done == total) println("@@PROGRESS " + done + " " + total);
            }
            json.write("\n]");
        }
        ifc.dispose();
        println("@@DONE " + ok + " " + failed + " " + done);
    }
}
