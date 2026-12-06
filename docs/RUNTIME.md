# Runtime portable embarqué

`npm run fetch-runtime` remplit `runtime/<os>-<arch>/` ; electron-builder copie ce dossier dans `resources/runtime` de l'application (`extraResources`).

```
runtime/linux-x64/
  jdk/            JDK 21 complet (Temurin) — Ghidra a besoin de javac
  ghidra/         Ghidra (seul le dossier os/ de la plateforme est conservé)
  tools/cfr.jar   CFR
  tools/jadx/     jadx
  tools/ilspy/    ilspycmd  +  dotnet/ (runtime .NET 8)
  bin/            upx, 7zz (ou 7za), …
  python/         Python 3.12 autonome (python-build-standalone)
  MANIFEST.json   versions, sources, licences, avertissements
```
Au démarrage, `src/runtime.js` place `bin/`, `python/` et `jdk/bin` en tête du `PATH`, définit `JAVA_HOME` et `DOTNET_ROOT`, et les moteurs cherchent d'abord ces fichiers. L'onglet Outils affiche « Inclus » pour chaque composant trouvé ; les autres restent installables.

Variables : `GD_RUNTIME` (dossier runtime alternatif), `GD_KEEP_JAVA_HOME=1` (ne pas écraser `JAVA_HOME`), `GITHUB_TOKEN` (limite de débit de l'API GitHub pendant `fetch-runtime`).

Licence de Ghidra Drop : GNU AGPL-3.0-or-later. Licences des composants embarqués (programmes séparés) : JDK (GPLv2 + Classpath Exception), Ghidra / jadx (Apache-2.0), CFR / ILSpy / .NET (MIT), UPX (GPLv2+ avec exception), 7-Zip (LGPL), Python (PSF). Les textes se trouvent dans chaque dossier (`legal/`, `LICENSE`…) et sont conservés dans le paquet.
Limites connues : pas d'UPX officiel pour macOS ; ILSpy / .NET ne se préparent que sur la plateforme de la machine de build ; sans 7zz, `7za` ne lit ni les installeurs NSIS ni les AppImage.
