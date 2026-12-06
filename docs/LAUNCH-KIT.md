# Kit de lancement (pour faire connaître le projet)

## Avant de publier
- [ ] Remplacer `VOTRE-PSEUDO` partout, ajouter votre nom dans `LICENSE`.
- [ ] Dépôt GitHub : description + site (`https://VOTRE-PSEUDO.github.io/ghidra-drop/`), **topics** : `ghidra` `decompiler` `deobfuscation` `reverse-engineering` `malware-analysis` `electron` `javascript-deobfuscator` `apk` `dotnet` `security-tools`.
- [ ] *Settings › Pages* : source « GitHub Actions » (workflow `pages.yml`).
- [ ] *Settings › General › Social preview* : envoyer `docs/social-preview.png`.
- [ ] Tag `v1.7.0` pour lancer la release ; vérifier les fichiers téléchargeables.
- [ ] Ajouter un court GIF / vidéo (glisser-déposer → résultat) en haut du README : c'est ce qui convainc le plus.

## Textes prêts à copier
**Titre** : Ghidra Drop – drop a program, get it decompiled and deobfuscated (open source)

**Show HN / Reddit (r/ReverseEngineering, r/opensource, r/netsec, r/electronjs)** :
> I built Ghidra Drop, an open-source desktop app: drag one or many programs in and it detects the format, decompiles it (Ghidra for native code, CFR for Java, jadx for Android, ILSpy for .NET, PyInstaller/Electron/WebAssembly extraction…) and automatically deobfuscates JavaScript/Python/PHP/Shell/PowerShell layers. It also lists URLs, IPs and suspicious behaviours found in the result. Nothing analysed is ever executed. AGPL-3.0, Linux/Windows/macOS. Feedback welcome: <lien>

**Version française (forums, Discord, LinuxFR)** :
> Ghidra Drop : un logiciel libre pour décompiler et désobfusquer par simple glisser-déposer (Ghidra, Java, Android, .NET, Python, Electron…). Plusieurs fichiers en même temps, indicateurs (URL, IP, comportements), tout est inclus. Licence AGPL-3.0. <lien>

## Où le publier
Show HN, Reddit (ci-dessus), LinuxFR, Korben (envoyer un mail), awesome-lists (`awesome-reversing`, `awesome-electron`, `awesome-malware-analysis` : proposer une PR), Product Hunt, X / Mastodon / Bluesky avec le GIF, AUR / Homebrew / winget (modèles dans `packaging/`).
Ne gonflez pas artificiellement les étoiles (achat, échanges) : GitHub l'interdit.
