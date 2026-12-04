# Ghidra Drop

Déposez un ou plusieurs logiciels : le format est détecté (ELF, PE, Mach-O, APK/DEX…) et le code est décompilé avec **Ghidra** (mode headless). Plusieurs logiciels sont analysés en même temps (réglable).

## Installer
    sudo apt install ./ghidra-drop_1.0.0_amd64.deb
    sudo apt install openjdk-21-jdk     # Java + javac (requis par Ghidra)

Au premier lancement, si Ghidra n'est pas détecté, cliquez « Installer Ghidra » (téléchargement officiel GitHub),
ou choisissez son dossier dans Réglages. Ghidra est aussi trouvé dans /opt, ~/ghidra*, $GHIDRA_INSTALL_DIR.

## Utiliser
Glissez des fichiers dans la fenêtre (ou « Choisir des fichiers », ou `ghidra-drop prog1 prog2` en ligne de commande).
Cliquez une tuile pour voir les fonctions, chercher dans le code, copier ou exporter en .c.

## Développer
    npm install && npm start
    npm test            # test de la file d'attente avec un faux Ghidra
    npm run dist        # construit dist/ghidra-drop_1.0.0_amd64.deb

Le script `ghidra_scripts/ExportDecompiled.java` est exécuté par Ghidra sur chaque programme importé.
