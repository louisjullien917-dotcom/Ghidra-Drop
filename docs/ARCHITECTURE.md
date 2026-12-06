# Architecture

- `src/main.js` : fenêtre, IPC, configuration. `src/preload.js` : pont `api` (contextBridge).
- `src/detect.js` : détection par octets magiques (ELF, PE, Mach-O, class, DEX, wasm, zip, asar, pyc, texte, dossiers).
- `src/jobs.js` : file d'attente (concurrence réglable), choix du moteur, désobfuscation, résultats dans `userData/analyses/<id>/`.
- `src/ghidra.js` + `ghidra_scripts/ExportDecompiled.java` : Ghidra headless, progression `@@TOTAL/@@PROGRESS/@@DONE`.
- `src/engines.js` : moteurs source, asar, java, jadx, pyc, dotnet, archive, portable, jsbundle.
- `src/deobf/` : `detect.js` (heuristiques JS), `worker.js` (AST Babel, processus isolé), `layers.js` (couches statiques multi-langages), `native.js` (UPX / packers), `index.js` (orchestration).
- `src/manager.js` : onglet Outils et plugins Ghidra. `src/runtime.js` : runtime portable.
- `src/renderer/` : interface (HTML/CSS/JS sans framework).

Sécurité : les fichiers analysés ne sont jamais exécutés. Les décodeurs JavaScript sont évalués dans un processus Electron/Node séparé (`--permission`, mémoire limitée, environnement vidé, `unshare -rn` sur Linux quand disponible).
