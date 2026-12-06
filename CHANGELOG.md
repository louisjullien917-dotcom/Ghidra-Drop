# Changelog
Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) · versionnage [SemVer](https://semver.org/lang/fr/).

## [1.11.1]

- La modification se fait maintenant directement dans le volet de code de l’interface principale (bouton « Modifier » à côté de « Copier »), sans fenêtre séparée ni octets bruts : fonction en assembleur lisible pour les exécutables, métadonnées, modèle de discussion et description pour les .gguf. Barre d’enregistrement, demande à l’IA et restauration sous le code.

## [1.11.0]

- Modifier en code lisible : le bouton « Modifier » affiche la fonction en assembleur (capstone), on modifie les lignes, elles sont ré-assemblées (keystone) et écrites à la même place (complétées par des NOP, refusées si trop longues). L’IA locale (.gguf) peut expliquer le code en C lisible, ou modifier le code à partir d’une demande en français ; pour un modèle .gguf, elle peut aussi réécrire une métadonnée texte. Les octets bruts passent dans « Avancé ».

## [1.10.0]

- Nouveau : bouton « Modifier ». Modification directe du fichier, sans décompiler ni recompiler : éditeur hexadécimal pour exe, dll, ELF et tout autre fichier (adresse vers décalage, fonction sélectionnée, recherche texte ou octets, NOP, écriture), et édition des métadonnées des modèles .gguf (nom, contexte, modèle de discussion…) sans toucher aux poids. Sauvegarde « .orig » automatique et bouton Restaurer.

## [1.9.0]

- Nouveau : les modèles d’IA .gguf se déposent comme n’importe quel logiciel. Ghidra Drop lit l’en-tête (sans charger les poids) et affiche : résumé (architecture, paramètres, quantification, contexte), métadonnées, modèle de discussion, tableau de quantification, tenseurs, jetons spéciaux et vocabulaire. Avertit d’un fichier tronqué ou d’un modèle de discussion suspect.

## [1.8.0]

- Nouveau : décompilation assistée par IA locale. Choisissez un modèle .gguf dans Réglages › IA locale, puis « Réécrire lisiblement », « Expliquer » ou « Proposer des noms » sur n’importe quelle fonction (node-llama-cpp, 100 % hors ligne).
- Corrigé : quand Ghidra échoue sur un ELF ou un PE (ou que Java manque), le désassemblage objdump prend le relais au lieu d’afficher une erreur, avec la raison de l’échec.
- Corrigé : les permissions d’exécution de Ghidra, de son décompilateur et du JDK sont rétablies avant chaque analyse.

## [1.7.1]

- Corrigé : les AppImage qui ne contiennent pas d’application JavaScript échouaient ; leurs programmes ELF sont maintenant extraits (sans exécution) et analysés.
- Corrigé : détection plus fiable du squashfs, prise en charge des AppImage de type 1.

## [1.7.0]
### Licence
- Passage de MIT à **GNU AGPL-3.0-or-later** (`LICENSE`, en-têtes SPDX dans les sources).
### Ajouté
- Moteurs : PyInstaller (extraction sans exécution), WebAssembly (WAT), macros Office (olevba), désassemblage de secours (objdump) quand Ghidra est absent.
- Panneau Indicateurs (URL, IP, e-mails, clés, comportements suspects, verdict) ; récupération du code d'origine via les source maps.
- Réglages › À propos (étoile, bug, partage), vérification des mises à jour GitHub (désactivable).
- Outils : oletools, binutils. Page GitHub Pages, image de partage, kit de lancement, modèles AUR / Homebrew / winget, CITATION.cff.

## [1.6.0]
### Ajouté
- Runtime portable embarqué (JDK 21, Ghidra, CFR, jadx, ILSpy + .NET, UPX, 7-Zip, Python) via `npm run fetch-runtime`, détecté au démarrage ; l'onglet Outils affiche « Inclus ».
- Cibles Windows (installeur NSIS + portable) et macOS (dmg + zip), AppImage Linux ; CI et release GitHub Actions.
- Fichiers de dépôt : README (FR/EN), CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, modèles d'issues / PR, Dependabot, documentation.
### Modifié
- La désobfuscation est toujours active : le réglage a été retiré.

## [1.5.0]
- Désobfuscation multi-langages (Python, PHP, Ruby, Perl, Shell, PowerShell), détection des packers natifs, UPX.

## [1.4.0]
- Détection et désobfuscation du JavaScript, bouton « Voir l'original ».

## [1.3.0] et avant
- Moteurs multiples, applications Electron / portables, onglet Outils, plugins Ghidra.
