#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
/*
 * Prépare le runtime portable qui sera embarqué dans l'application (deb, AppImage, exe, .app) :
 *   runtime/<os>-<arch>/{jdk, ghidra, tools/{cfr.jar,jadx,ilspy}, dotnet, python, bin/{upx,7z}}
 *
 * Usage :  node scripts/fetch-runtime.js [--platform linux|win|mac] [--arch x64|arm64]
 *                                        [--only jdk,ghidra,...] [--skip python,dotnet,...]
 *                                        [--local-jdk /chemin/vers/jdk] [--strict]
 * Composants : jdk ghidra cfr jadx ilspy dotnet upx 7zip python
 * Sans --strict, un composant impossible à récupérer produit un avertissement (l'outil restera installable depuis l'onglet Outils).
 * Définir GITHUB_TOKEN pour éviter la limite de débit de l'API GitHub.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

const argv = process.argv.slice(2);
const opt = (n, d) => { const i = argv.indexOf('--' + n); return i >= 0 ? argv[i + 1] : d; };
const flag = (n) => argv.includes('--' + n);
const HOST = process.platform === 'win32' ? 'win' : process.platform === 'darwin' ? 'mac' : 'linux';
const PLAT = opt('platform', HOST);
const ARCH = opt('arch', process.arch === 'arm64' ? 'arm64' : 'x64');
const ALL = ['jdk', 'ghidra', 'cfr', 'jadx', 'ilspy', 'dotnet', 'upx', '7zip', 'python', 'oletools'];
const only = opt('only', '') ? opt('only').split(',') : ALL;
const skip = opt('skip', '') ? opt('skip').split(',') : [];
const want = (c) => only.includes(c) && !skip.includes(c);
const OUT = path.join(__dirname, '..', 'runtime', `${PLAT}-${ARCH}`);
const CACHE = path.join(__dirname, '..', 'runtime', '.cache');
const WIN = PLAT === 'win';
const exe = (n) => (WIN ? n + '.exe' : n);
const warnings = [];
const manifest = { platform: PLAT, arch: ARCH, date: new Date().toISOString(), components: {} };

const log = (...a) => console.log('[runtime]', ...a);
const warn = (c, e) => { warnings.push(`${c} : ${e.message || e}`); console.warn(`[runtime] AVERTISSEMENT ${c} : ${e.message || e}`); };

/* ---------- réseau ---------- */
const gh = () => ({ 'User-Agent': 'ghidra-drop-build', Accept: 'application/vnd.github+json', ...(process.env.GITHUB_TOKEN ? { Authorization: 'Bearer ' + process.env.GITHUB_TOKEN } : {}) });
async function ghRelease(repo, tag) {
  const r = await fetch(`https://api.github.com/repos/${repo}/releases/${tag ? 'tags/' + tag : 'latest'}`, { headers: gh() });
  if (!r.ok) throw new Error(`GitHub ${repo} : HTTP ${r.status}`);
  return r.json();
}
async function download(url, dest, label) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  if (fs.existsSync(dest) && fs.statSync(dest).size > 1000) { log(`${label} : déjà téléchargé`); return dest; }
  log(`téléchargement ${label}…`);
  const r = await fetch(url, { headers: { 'User-Agent': 'ghidra-drop-build' }, redirect: 'follow' });
  if (!r.ok || !r.body) throw new Error(`${label} : HTTP ${r.status}`);
  const tmp = dest + '.part';
  const ws = fs.createWriteStream(tmp);
  const rd = r.body.getReader();
  for (;;) { const { done, value } = await rd.read(); if (done) break; if (!ws.write(value)) await new Promise((x) => ws.once('drain', x)); }
  await new Promise((x) => ws.end(x));
  fs.renameSync(tmp, dest);
  return dest;
}

/* ---------- archives ---------- */
function sevenZip() {
  try { return require('7zip-bin').path7za; } catch { throw new Error('module npm « 7zip-bin » manquant (npm install)'); }
}
function extract(archive, dest) {
  fs.mkdirSync(dest, { recursive: true });
  let r;
  if (/\.(zip|7z)$/i.test(archive)) {
    const z = sevenZip();
    try { fs.chmodSync(z, 0o755); } catch {}
    r = spawnSync(z, ['x', '-y', `-o${dest}`, archive], { encoding: 'utf8' });
  } else r = spawnSync('tar', ['-xf', archive, '-C', dest], { encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`extraction de ${path.basename(archive)} : ${(r.stderr || r.error?.message || '').slice(0, 300)}`);
}
/** Extrait puis déplace le contenu du dossier unique racine vers `to` (remplace `to`). */
function extractStripped(archive, to) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gd-x-'));
  try {
    extract(archive, tmp);
    let root = tmp;
    const ents = fs.readdirSync(tmp);
    if (ents.length === 1 && fs.statSync(path.join(tmp, ents[0])).isDirectory()) root = path.join(tmp, ents[0]);
    fs.rmSync(to, { recursive: true, force: true });
    fs.mkdirSync(path.dirname(to), { recursive: true });
    fs.cpSync(root, to, { recursive: true, verbatimSymlinks: true });
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
}
const rm = (...p) => fs.rmSync(path.join(...p), { recursive: true, force: true });
const chmodX = (f) => { try { fs.chmodSync(f, 0o755); } catch {} };
function chmodTree(dir, names) {
  if (WIN || !fs.existsSync(dir)) return;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) chmodTree(p, names);
    else if (names.test(e.name) || /^(java|javac|jar|keytool|jlink|jfr|jrunscript|launch\.sh|analyzeHeadless|ghidraRun|jadx|ilspycmd|upx|7zz|7z|python3?)$/.test(e.name)) chmodX(p);
  }
}

/* ---------- composants ---------- */
const adoptOS = { linux: 'linux', win: 'windows', mac: 'mac' }[PLAT];
const adoptArch = ARCH === 'arm64' ? 'aarch64' : 'x64';

async function jdk() {
  const dest = path.join(OUT, 'jdk');
  const local = opt('local-jdk', '');
  if (local) {
    rm(dest);
    fs.cpSync(local, dest, { recursive: true, dereference: true });
    manifest.components.jdk = { source: 'local:' + local };
  } else {
    const url = `https://api.adoptium.net/v3/binary/latest/21/ga/${adoptOS}/${adoptArch}/jdk/hotspot/normal/eclipse`;
    const file = path.join(CACHE, `jdk21-${PLAT}-${ARCH}${WIN ? '.zip' : '.tar.gz'}`);
    await download(url, file, 'Temurin JDK 21');
    extractStripped(file, dest);
    manifest.components.jdk = { source: 'Eclipse Temurin 21 (adoptium.net)', licence: 'GPLv2 + Classpath Exception' };
  }
  // macOS : Contents/Home ; allègement : démos, exemples, sources, pages de manuel (on garde « legal »)
  const home = fs.existsSync(path.join(dest, 'Contents', 'Home')) ? path.join(dest, 'Contents', 'Home') : dest;
  for (const d of ['demo', 'sample', 'man', 'jmods', 'docs']) rm(home, d);
  rm(home, 'lib', 'src.zip');
  chmodTree(path.join(home, 'bin'), /./);
  chmodTree(path.join(home, 'lib'), /^jspawnhelper$|^chrome-sandbox$/);
  if (!fs.existsSync(path.join(home, 'bin', exe('javac')))) throw new Error('ce JDK ne contient pas javac (il faut un JDK complet)');
}

const OS_DIRS = { linux: { x64: 'linux_x86_64', arm64: 'linux_arm_64' }, mac: { x64: 'mac_x86_64', arm64: 'mac_arm_64' }, win: { x64: 'win_x86_64' } };
function pruneOtherOs(dir) {
  const keep = OS_DIRS[PLAT]?.[ARCH];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!e.isDirectory()) continue;
    const p = path.join(dir, e.name);
    if (e.name === 'os') {
      for (const s of fs.readdirSync(p)) if (s !== keep) fs.rmSync(path.join(p, s), { recursive: true, force: true });
    } else pruneOtherOs(p);
  }
}
async function ghidra() {
  const rel = await ghRelease('NationalSecurityAgency/ghidra');
  const a = rel.assets.find((x) => /^ghidra_.*_PUBLIC_.*\.zip$/.test(x.name));
  if (!a) throw new Error('archive Ghidra introuvable');
  const file = await download(a.browser_download_url, path.join(CACHE, a.name), a.name);
  const dest = path.join(OUT, 'ghidra');
  extractStripped(file, dest);
  pruneOtherOs(dest);
  rm(dest, 'docs');
  chmodTree(path.join(dest, 'support'), /\.sh$/);
  chmodTree(path.join(dest, 'Ghidra', 'Features', 'Decompiler', 'os'), /./);
  manifest.components.ghidra = { version: rel.tag_name, source: 'github.com/NationalSecurityAgency/ghidra', licence: 'Apache-2.0' };
}

async function cfr() {
  const ver = '0.152';
  await download(`https://repo1.maven.org/maven2/org/benf/cfr/${ver}/cfr-${ver}.jar`, path.join(OUT, 'tools', 'cfr.jar'), 'CFR ' + ver);
  manifest.components.cfr = { version: ver, source: 'Maven Central', licence: 'MIT' };
}

async function jadx() {
  const rel = await ghRelease('skylot/jadx');
  const a = rel.assets.find((x) => /^jadx-[\d.]+\.zip$/.test(x.name));
  if (!a) throw new Error('archive jadx introuvable');
  const file = await download(a.browser_download_url, path.join(CACHE, a.name), a.name);
  const dest = path.join(OUT, 'tools', 'jadx');
  rm(dest);
  extract(file, dest);
  chmodX(path.join(dest, 'bin', 'jadx'));
  manifest.components.jadx = { version: rel.tag_name, source: 'github.com/skylot/jadx', licence: 'Apache-2.0' };
}

async function upx() {
  if (PLAT === 'mac') throw new Error('pas de binaire UPX officiel pour macOS');
  const rel = await ghRelease('upx/upx');
  const suffix = WIN ? 'win64.zip' : ARCH === 'arm64' ? 'arm64_linux.tar.xz' : 'amd64_linux.tar.xz';
  const a = rel.assets.find((x) => x.name.endsWith(suffix));
  if (!a) throw new Error('archive UPX introuvable (' + suffix + ')');
  const file = await download(a.browser_download_url, path.join(CACHE, a.name), a.name);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gd-upx-'));
  try {
    extract(file, tmp);
    const sub = fs.readdirSync(tmp)[0];
    fs.mkdirSync(path.join(OUT, 'bin'), { recursive: true });
    fs.copyFileSync(path.join(tmp, sub, exe('upx')), path.join(OUT, 'bin', exe('upx')));
    chmodX(path.join(OUT, 'bin', exe('upx')));
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  manifest.components.upx = { version: rel.tag_name, source: 'github.com/upx/upx', licence: 'GPLv2+ with special exception' };
}

async function sevenzip() {
  fs.mkdirSync(path.join(OUT, 'bin'), { recursive: true });
  // 7-Zip complet (NSIS, squashfs/AppImage…) quand il est téléchargeable, sinon 7za de « 7zip-bin »
  try {
    const rel = await ghRelease('ip7z/7zip');
    const suffix = PLAT === 'mac' ? '-mac.tar.xz' : PLAT === 'linux' ? (ARCH === 'arm64' ? '-linux-arm64.tar.xz' : '-linux-x64.tar.xz') : '';
    const a = suffix && rel.assets.find((x) => x.name.endsWith(suffix));
    if (!a) throw new Error('pas d’archive 7zz pour cette plateforme');
    const file = await download(a.browser_download_url, path.join(CACHE, a.name), a.name);
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gd-7z-'));
    try {
      extract(file, tmp);
      fs.copyFileSync(path.join(tmp, '7zz'), path.join(OUT, 'bin', '7zz'));
      chmodX(path.join(OUT, 'bin', '7zz'));
    } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
    manifest.components['7zip'] = { version: rel.tag_name, source: 'github.com/ip7z/7zip (7zz)', licence: 'LGPL + unRAR restriction' };
    return;
  } catch (e) { log('7zz indisponible (' + e.message + ') : repli sur 7za'); }
  const z = sevenZip();
  fs.copyFileSync(z, path.join(OUT, 'bin', exe('7za')));
  chmodX(path.join(OUT, 'bin', exe('7za')));
  manifest.components['7zip'] = { source: 'npm 7zip-bin (7za)', licence: 'LGPL', note: 'formats limités : pas de NSIS ni de squashfs' };
}

async function python() {
  const rel = await ghRelease('astral-sh/python-build-standalone');
  const triple = { 'linux-x64': 'x86_64-unknown-linux-gnu', 'linux-arm64': 'aarch64-unknown-linux-gnu', 'mac-x64': 'x86_64-apple-darwin', 'mac-arm64': 'aarch64-apple-darwin', 'win-x64': 'x86_64-pc-windows-msvc' }[`${PLAT}-${ARCH}`];
  if (!triple) throw new Error('plateforme non prise en charge');
  const re = new RegExp(`^cpython-3\\.12\\.\\d+\\+\\d+-${triple}-install_only_stripped\\.tar\\.gz$`);
  const a = rel.assets.find((x) => re.test(x.name)) || rel.assets.find((x) => new RegExp(`^cpython-3\\.\\d+\\.\\d+\\+\\d+-${triple}-install_only_stripped\\.tar\\.gz$`).test(x.name));
  if (!a) throw new Error('archive Python introuvable');
  const file = await download(a.browser_download_url, path.join(CACHE, a.name), a.name);
  extractStripped(file, path.join(OUT, 'python'));
  chmodTree(path.join(OUT, 'python', 'bin'), /./);
  manifest.components.python = { source: a.name, licence: 'PSF' };
}

async function dotnet() {
  if (PLAT !== HOST) throw new Error('le runtime .NET ne s’installe que pour la plateforme de la machine de build');
  const dest = path.join(OUT, 'dotnet');
  rm(dest);
  if (WIN) {
    const sc = await download('https://dot.net/v1/dotnet-install.ps1', path.join(CACHE, 'dotnet-install.ps1'), 'dotnet-install.ps1');
    const r = spawnSync('powershell', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', sc, '-Runtime', 'dotnet', '-Channel', '8.0', '-InstallDir', dest, '-Architecture', ARCH], { stdio: 'inherit' });
    if (r.status !== 0) throw new Error('dotnet-install.ps1 a échoué');
  } else {
    const sc = await download('https://dot.net/v1/dotnet-install.sh', path.join(CACHE, 'dotnet-install.sh'), 'dotnet-install.sh');
    const r = spawnSync('bash', [sc, '--runtime', 'dotnet', '--channel', '8.0', '--install-dir', dest, '--architecture', ARCH], { stdio: 'inherit' });
    if (r.status !== 0) throw new Error('dotnet-install.sh a échoué');
  }
  manifest.components.dotnet = { version: '8.0 (runtime)', source: 'dot.net', licence: 'MIT' };
}

async function ilspy() {
  if (PLAT !== HOST) throw new Error('ilspycmd ne s’installe que pour la plateforme de la machine de build');
  const t = spawnSync('dotnet', ['--version'], { encoding: 'utf8' });
  if (t.status !== 0) throw new Error('le SDK .NET est nécessaire sur la machine de build (« dotnet tool install »)');
  const dest = path.join(OUT, 'tools', 'ilspy');
  rm(dest);
  const r = spawnSync('dotnet', ['tool', 'install', 'ilspycmd', '--tool-path', dest], { encoding: 'utf8' });
  if (r.status !== 0) throw new Error('dotnet tool install : ' + (r.stderr || r.stdout || '').slice(0, 300));
  manifest.components.ilspy = { source: 'NuGet ilspycmd', licence: 'MIT' };
}

async function oletools() {
  const py = spawnSync(process.platform === 'win32' ? 'python' : 'python3', ['-m', 'pip', 'install', '--disable-pip-version-check', '--target', path.join(OUT, 'tools', 'pylib'), 'oletools'], { stdio: 'inherit' });
  if (py.status !== 0) throw new Error('pip install oletools a échoué (python3 + pip requis sur la machine de build)');
  manifest.components.oletools = { source: 'PyPI', licence: 'BSD-2-Clause' };
}

const STEPS = { oletools, jdk, ghidra, cfr, jadx, ilspy, dotnet, upx, '7zip': sevenzip, python };

(async () => {
  fs.mkdirSync(OUT, { recursive: true });
  log(`cible ${PLAT}-${ARCH} → ${OUT}`);
  for (const c of ALL) {
    if (!want(c)) continue;
    try { await STEPS[c](); log(`OK ${c}`); } catch (e) { warn(c, e); }
  }
  manifest.warnings = warnings;
  fs.writeFileSync(path.join(OUT, 'MANIFEST.json'), JSON.stringify(manifest, null, 2));
  const du = spawnSync('du', ['-sh', OUT], { encoding: 'utf8' });
  if (du.stdout) log('taille :', du.stdout.split('\t')[0]);
  if (warnings.length) {
    console.warn(`[runtime] ${warnings.length} composant(s) manquant(s) :\n - ` + warnings.join('\n - '));
    if (flag('strict')) process.exit(1);
  }
})();
