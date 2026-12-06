// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Runtime portable embarqué : JDK, Ghidra, CFR, jadx, ILSpy + .NET, UPX, 7-Zip, Python.
// Les fichiers sont placés dans <resources>/runtime (application installée) ou <projet>/runtime/<os>-<arch> (développement)
// par `npm run fetch-runtime`. Tout ce qui est présent est prioritaire sur le système ; ce qui manque reste installable dans Outils.
const fs = require('fs');
const path = require('path');

const WIN = process.platform === 'win32';
const MAC = process.platform === 'darwin';
const OSNAME = WIN ? 'win' : MAC ? 'mac' : 'linux';
const exe = (n) => (WIN ? n + '.exe' : n);
const script = (n) => (WIN ? n + '.bat' : n);

function root() {
  const cands = [];
  if (process.env.GD_RUNTIME) cands.push(process.env.GD_RUNTIME);
  if (process.resourcesPath) cands.push(path.join(process.resourcesPath, 'runtime'));
  cands.push(path.join(__dirname, '..', 'runtime', `${OSNAME}-${process.arch}`));
  return cands.find((d) => { try { return fs.statSync(d).isDirectory(); } catch { return false; } }) || '';
}
const R = root();
const p = (...a) => (R ? path.join(R, ...a) : '');
const has = (f) => { try { return !!f && fs.existsSync(f); } catch { return false; } };

/** JAVA_HOME du JDK embarqué (gère la disposition macOS Contents/Home). */
function jdkHome() {
  for (const h of [p('jdk'), p('jdk', 'Contents', 'Home')]) if (has(path.join(h, 'bin', exe('java')))) return h;
  return '';
}
const ghidraDir = () => (has(p('ghidra', 'support', script('analyzeHeadless'))) ? p('ghidra') : '');
const cfrJar = () => (has(p('tools', 'cfr.jar')) ? p('tools', 'cfr.jar') : '');
const jadxBin = () => (has(p('tools', 'jadx', 'bin', script('jadx'))) ? p('tools', 'jadx', 'bin', script('jadx')) : '');
const ilspyBin = () => (has(p('tools', 'ilspy', exe('ilspycmd'))) ? p('tools', 'ilspy', exe('ilspycmd')) : '');
const dotnetRoot = () => (has(p('dotnet', exe('dotnet'))) ? p('dotnet') : '');
const upxBin = () => (has(p('bin', exe('upx'))) ? p('bin', exe('upx')) : '');
const pythonBin = () => { for (const f of [p('python', 'bin', 'python3'), p('python', exe('python'))]) if (has(f)) return f; return ''; };

/** Dossiers à placer en tête du PATH pour que which('7z'), which('upx'), python3… trouvent d'abord les versions embarquées. */
function binDirs() {
  const d = [];
  if (!R) return d;
  if (has(p('bin'))) d.push(p('bin'));
  const py = pythonBin();
  if (py) d.push(path.dirname(py));
  const jh = jdkHome();
  if (jh) d.push(path.join(jh, 'bin'));
  return d;
}

/** Configure l'environnement du processus : PATH, JAVA_HOME, DOTNET_ROOT. À appeler au démarrage. */
function apply(env = process.env) {
  if (!R) return;
  const dirs = binDirs();
  if (dirs.length) env.PATH = dirs.join(path.delimiter) + path.delimiter + (env.PATH || '');
  const jh = jdkHome();
  if (jh && !env.GD_KEEP_JAVA_HOME) env.JAVA_HOME = jh;
  const dn = dotnetRoot();
  if (dn) { env.DOTNET_ROOT = dn; env.DOTNET_CLI_TELEMETRY_OPTOUT = '1'; env.DOTNET_NOLOGO = '1'; }
}

/** Ce qui est embarqué (pour l'onglet Outils). */
function bundled() {
  return {
    root: R,
    jdk: !!jdkHome(), ghidra: !!ghidraDir(), cfr: !!cfrJar(), jadx: !!jadxBin(), ilspy: !!ilspyBin(),
    dotnet: !!dotnetRoot(), upx: !!upxBin(), sevenZip: has(p('bin', exe('7z'))) || has(p('bin', exe('7zz'))) || has(p('bin', exe('7za'))),
    python: !!pythonBin(), oletools: has(p('tools', 'pylib', 'oletools')), squashfs: has(p('bin', exe('unsquashfs'))),
  };
}

module.exports = { OSNAME, WIN, MAC, exe, script, root: () => R, jdkHome, ghidraDir, cfrJar, jadxBin, ilspyBin, dotnetRoot, upxBin, pythonBin, apply, bundled };
