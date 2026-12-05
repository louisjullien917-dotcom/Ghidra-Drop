<img width="256" height="256" alt="icon" src="https://github.com/user-attachments/assets/73c2abbc-c255-47c3-8e5d-7dc9f46e19b4" />

# Ghidra-Drop
# Ghidra Drop

https://img.shields.io/badge/License-AGPL%20v3-blue
https://img.shields.io/badge/Platform-Linux-green
https://img.shields.io/badge/Electron-Latest-blue
https://img.shields.io/badge/Status-Active-success

## Présentation

Ghidra Drop est une application moderne de rétro-ingénierie et de décompilation conçue pour simplifier l'analyse de logiciels, binaires, archives et codes sources.

Le projet regroupe plusieurs outils reconnus dans le domaine du reverse engineering afin d'offrir une interface graphique simple, rapide et intuitive.

Grâce à Ghidra Drop, il est possible d'examiner un programme, d'explorer ses fonctions, de consulter son code décompilé, de rechercher des éléments précis et de désobfusquer automatiquement plusieurs langages.

L'objectif est de rendre les fonctionnalités avancées de Ghidra accessibles sans nécessiter de configuration complexe.

---

# Captures d'écran

## Analyse et désobfuscation

docs/screenshots/analyse.png

Cette vue principale permet :

- d'importer plusieurs logiciels simultanément ;
- de surveiller la progression des analyses ;
- d'explorer le code décompilé ;
- de rechercher dans le code ;
- de visualiser les résultats de désobfuscation ;
- d'exporter le code récupéré.

---

## Réglages

docs/screenshots/settings.png

La page de configuration permet :

- la détection automatique de Ghidra ;
- la configuration du nombre d'analyses simultanées ;
- le réglage des délais d'analyse ;
- l'activation ou non de la désobfuscation automatique ;
- la visualisation des composants installés.

---

## Gestionnaire d'outils

docs/screenshots/tools.png

Le gestionnaire intégré permet d'installer facilement :

- Ghidra
- CFR
- jadx
- ILSpy
- Java JDK
- p7zip
- UPX
- squashfs-tools

Sans avoir à chercher manuellement les différents composants.

---

# Fonctionnalités

## Décompilation native

Prise en charge de nombreux formats binaires :

- ELF
- EXE
- DLL
- Mach-O
- Rust
- Go
- C
- C++

Les analyses sont réalisées via Ghidra en mode Headless.

---

## Analyse Android

Formats compatibles :

- APK
- DEX

Utilisation de jadx pour récupérer le code Java associé aux applications Android.

---

## Analyse Java

Formats compatibles :

- .jar
- .class

Décompilation via CFR.

---

## Analyse .NET

Formats compatibles :

- exe managés
- dll managées

Décompilation via ILSpy.

---

## Applications Electron

Ghidra Drop détecte automatiquement :

- app.asar
- applications Electron
- archives contenant des applications Electron

Le JavaScript extrait est automatiquement reformatté afin d'améliorer sa lisibilité.

---

## Analyse de code source

Ouverture directe de :

- JavaScript
- TypeScript
- Python
- C
- C++
- C#
- Java
- Go
- Rust
- PHP
- Ruby
- Shell
- PowerShell

sans passer par une phase de décompilation.

---

## Archives

Formats pris en charge :

- ZIP
- TAR
- TAR.GZ
- TAR.XZ
- DEB
- 7Z

Les fichiers trouvés dans les archives peuvent être analysés automatiquement.

---

# Désobfuscation avancée

Ghidra Drop intègre un moteur de désobfuscation capable de détecter automatiquement :

## JavaScript

- JSFuck
- Dean Edwards Packer
- eval(atob())
- tableaux de chaînes
- chaînes Unicode
- chaînes hexadécimales
- contrôle de flux aplati

## Langages de script

Support :

- Python
- PHP
- Shell
- PowerShell
- Perl
- Ruby

Décodage des couches successives :

- Base64
- Hex
- ROT13
- Gzip
- Zlib

Aucune exécution de code potentiellement dangereux n'est nécessaire.

---

# Détection de packers

Reconnaissance automatique de :

- UPX
- ASPack
- Themida
- VMProtect

Lorsque UPX est installé, la décompression peut être effectuée automatiquement.

---

# Recherche dans le code

Le visualiseur intégré permet :

- recherche plein texte ;
- navigation rapide ;
- copie de fonctions ;
- coloration syntaxique ;
- export du code.

---

# Gestion des analyses

Le moteur d'analyse autorise :

- plusieurs analyses simultanées ;
- limitation du nombre de tâches ;
- délais personnalisés ;
- annulation d'une analyse ;
- relance rapide.

---

# Outils inclus

## Ghidra

Décompilation des programmes natifs.

## CFR

Décompilation Java.

## jadx

Analyse Android.

## ILSpy

Analyse .NET.

## Babel

Analyse AST JavaScript.

---

# Installation

## Version AppImage

```bash
chmod +x GhidraDrop.AppImage
./GhidraDrop.AppImage
```

## Version Debian

```bash
sudo dpkg -i ghidra-drop.deb
```

## Compilation depuis les sources

```bash
git clone https://github.com/votre-utilisateur/ghidra-drop.git

cd ghidra-drop

npm install

npm run build
```

---

# Dépendances principales

- Electron
- Node.js
- Ghidra
- CFR
- jadx
- ILSpy
- Babel
- p7zip
- UPX

---

# Cas d'utilisation

## Audit de sécurité

Inspection de binaires inconnus.

## Reverse Engineering

Étude du fonctionnement interne d'un logiciel.

## Analyse de malware

Compréhension de comportements suspects dans un environnement contrôlé.

## Recherche

Étude académique et pédagogique.

## Interopérabilité

Comprendre des formats ou protocoles existants.

## Développement

Débogage et compréhension de projets anciens.

---

# Performances

L'application est optimisée pour :

- les processeurs multicœurs ;
- les grands projets ;
- les analyses parallèles ;
- les archives complexes.

Les tâches sont exécutées séparément afin d'améliorer la stabilité générale de l'application.

---

# Structure du projet

```text
ghidra-drop/
├── src/
├── ghidra_scripts/
├── docs/
│   └── screenshots/
├── assets/
├── build/
├── package.json
├── LICENSE
├── README.md
└── THIRD_PARTY_NOTICES.md
```

---

# Feuille de route

Fonctionnalités envisagées :

- thèmes personnalisés ;
- export HTML ;
- export PDF ;
- rapports automatisés ;
- plugins communautaires ;
- prise en charge de nouveaux packers ;
- amélioration de la désobfuscation.

---

# Licence

Ce projet est distribué sous la licence GNU Affero General Public License v3.0 (AGPL-3.0).

Vous êtes libre :

- d'utiliser ;
- d'étudier ;
- de modifier ;
- de redistribuer ;

le logiciel conformément aux termes de l'AGPL-3.0.

Voir le fichier LICENSE pour le texte complet de la licence.

---

# Composants tiers

Le projet utilise plusieurs logiciels tiers dont :

- Ghidra
- CFR
- jadx
- ILSpy

Consultez le fichier THIRD_PARTY_NOTICES.md pour plus d'informations.

---

# Avertissement

Ghidra Drop est destiné à l'analyse de logiciels que vous êtes légalement autorisé à étudier.

L'utilisateur est seul responsable du respect des lois, réglementations et licences applicables dans son pays.

---

# Auteur

Louis

---

Développé avec ❤️ en utilisant Electron, Node.js et Ghidra.
