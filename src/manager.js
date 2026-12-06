// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Installation / suppression des décompilateurs et des plugins (extensions) Ghidra.
const fs = require('./fsx');
const os = require('os');
const path = require('path');
const E = require('./engines');
const RT = require('./runtime');
const G = require('./ghidra');

const pkexec = () => E.which('pkexec');

/* ------------------------------------------------------------------ */
/*  Outils                                                             */
/* ------------------------------------------------------------------ */
const BUNDLE_KEY = { ghidra: 'ghidra', cfr: 'cfr', jadx: 'jadx', ilspy: 'ilspy', jdk: 'jdk', dotnet: 'dotnet', squashfs: 'squashfs', upx: 'upx', p7zip: 'sevenZip', oletools: 'oletools' };
/** Les outils fournis avec l'application sont marqués « Inclus » : rien à installer. */
function listTools(opts) {
  const b = RT.bundled();
  return listToolsRaw(opts).map((t) => {
    const k = BUNDLE_KEY[t.id];
    if (!k || !b[k]) return t;
    return { ...t, installed: true, bundled: true, removable: false, blocked: false, detail: 'Inclus dans l’application (portable)' };
  });
}

function listToolsRaw({ dataDir, cfg }) {
  const gdir = G.findGhidra(dataDir, cfg.ghidraDir);
  const jv = G.findJava(cfg.javaHome);
  const own = (d) => fs.existsSync(path.join(dataDir, 'tools', d));
  const jadxSys = E.which('jadx');
  const t = E.toolsStatus(dataDir);
  const dotnet = E.which('dotnet');
  return [
    { id: 'ghidra', group: 'dec', name: 'Ghidra', desc: 'Décompile les programmes natifs : C, C++, Rust, Go (ELF, EXE, DLL, Mach-O).', installed: !!gdir, detail: gdir ? `version ${G.ghidraVersion(gdir) || '?'} — ${gdir}` : '≈ 400 Mo, depuis GitHub (NSA)', removable: !!gdir && gdir.startsWith(path.join(dataDir, 'ghidra')), action: gdir ? 'Mettre à jour' : 'Installer' },
    { id: 'cfr', group: 'dec', name: 'CFR', desc: 'Décompile le bytecode Java (.jar, .class) en code source Java.', installed: t.cfr, detail: t.cfr ? 'installé' : '≈ 2 Mo, depuis Maven Central', removable: t.cfr, action: 'Installer' },
    { id: 'jadx', group: 'dec', name: 'jadx', desc: 'Décompile les applications Android (.apk, .dex) en Java.', installed: t.jadx, detail: jadxSys && !own('jadx') ? `système : ${jadxSys}` : t.jadx ? 'installé' : '≈ 30 Mo, depuis GitHub', removable: own('jadx'), action: 'Installer' },
    { id: 'ilspy', group: 'dec', name: 'ILSpy (ilspycmd)', desc: 'Décompile les programmes .NET (C#, VB) : .exe et .dll managés.', installed: t.ilspy, detail: t.ilspy ? 'installé' : dotnet ? 'via « dotnet tool install »' : 'demande le SDK .NET (voir ci-dessous)', removable: own('ilspy'), action: 'Installer', blocked: !dotnet && !t.ilspy },
    { id: 'jdk', group: 'sys', name: 'Java JDK 21', desc: 'Requis par Ghidra, CFR et jadx. Installation système (mot de passe demandé).', installed: !!jv.java && !!jv.javac, detail: jv.javac ? `javac ${jv.javac.major}` : jv.java ? 'JRE seul : le JDK (javac) manque' : 'absent', removable: false, action: 'Installer', blocked: !pkexec() },
    { id: 'dotnet', group: 'sys', name: 'SDK .NET 8', desc: 'Requis pour installer ILSpy. Installation système (mot de passe demandé).', installed: !!dotnet, detail: dotnet ? dotnet : 'absent', removable: false, action: 'Installer', blocked: !pkexec() },
    { id: 'squashfs', group: 'sys', name: 'squashfs-tools', desc: 'Pour ouvrir les AppImage (applications portables Linux).', installed: !!E.which('unsquashfs'), detail: E.which('unsquashfs') || 'absent', removable: false, action: 'Installer', blocked: !pkexec() },
    { id: 'oletools', group: 'dec', name: 'oletools (olevba)', desc: 'Extrait et décode les macros VBA des documents Office (.doc, .xls, .docm, .xlsm…).', installed: !!(E.which('olevba') || fs.existsSync(path.join(dataDir, 'tools', 'pylib', 'oletools'))), detail: 'via pip (≈ 3 Mo)', removable: fs.existsSync(path.join(dataDir, 'tools', 'pylib', 'oletools')), action: 'Installer', blocked: !(E.which('python3') || E.which('python')) },
    { id: 'binutils', group: 'sys', name: 'binutils (objdump)', desc: 'Désassemblage de secours quand Ghidra est absent. Installation système (mot de passe demandé).', installed: !!E.which('objdump'), detail: E.which('objdump') || 'absent', removable: false, action: 'Installer', blocked: !pkexec() },
    { id: 'upx', group: 'sys', name: 'UPX', desc: 'Retire automatiquement la compression UPX des programmes avant la décompilation.', installed: !!E.which('upx'), detail: E.which('upx') || 'absent', removable: false, action: 'Installer', blocked: !pkexec() },
    { id: 'p7zip', group: 'sys', name: 'p7zip', desc: 'Pour ouvrir les .exe portables Electron (NSIS) et les archives .7z.', installed: !!(E.which('7zz') || E.which('7z')), detail: E.which('7z') || E.which('7zz') || 'absent', removable: false, action: 'Installer', blocked: !pkexec() },
  ];
}

async function aptInstall(script, onLine) {
  if (!pkexec()) throw new Error('pkexec est introuvable. Lancez à la main : ' + script);
  const r = await E.run('pkexec', ['sh', '-c', script], { onLine, timeoutMs: 15 * 60 * 1000 });
  if (r.code === 126 || r.code === 127) throw new Error('Authentification annulée ou refusée.');
  if (r.code !== 0) throw new Error('L’installation système a échoué (voir le journal).');
}

async function installTool(id, { dataDir, cfg, progress, log }) {
  switch (id) {
    case 'ghidra': {
      const dir = await G.installGhidra(path.join(dataDir, 'ghidra'), progress, log);
      cfg.ghidraDir = dir;
      return { cfgChanged: true };
    }
    case 'cfr': {
      const jar = path.join(dataDir, 'tools', 'cfr.jar');
      fs.rmSync(jar, { force: true });
      progress(0.1, 'Téléchargement de CFR…');
      await E.ensureCfr(dataDir, log);
      progress(1, 'CFR installé');
      return {};
    }
    case 'jadx': {
      progress(0.1, 'Téléchargement de jadx…');
      fs.rmSync(path.join(dataDir, 'tools', 'jadx'), { recursive: true, force: true });
      // on force le téléchargement même si jadx existe sur le système
      const sys = E.which('jadx');
      if (sys) log(`jadx système trouvé (${sys}) : il sera utilisé en priorité.`);
      else await E.ensureJadx(dataDir, log);
      progress(1, 'jadx installé');
      return {};
    }
    case 'ilspy': {
      const dotnet = E.which('dotnet');
      if (!dotnet) throw new Error('Le SDK .NET est absent : installez d’abord « SDK .NET 8 ».');
      const dir = path.join(dataDir, 'tools', 'ilspy');
      fs.mkdirSync(dir, { recursive: true });
      progress(0.2, 'Installation d’ILSpy (dotnet tool)…');
      const env = { ...process.env, DOTNET_CLI_TELEMETRY_OPTOUT: '1', DOTNET_NOLOGO: '1', DOTNET_CLI_HOME: path.join(dataDir, 'tools', 'dotnet-home') };
      const r = await E.run(dotnet, ['tool', 'install', '--tool-path', dir, 'ilspycmd'], { env, onLine: log });
      if (r.code !== 0) {
        const u = await E.run(dotnet, ['tool', 'update', '--tool-path', dir, 'ilspycmd'], { env, onLine: log });
        if (u.code !== 0) throw new Error('dotnet n’a pas pu installer ilspycmd (voir le journal).');
      }
      progress(1, 'ILSpy installé');
      return {};
    }
    case 'jdk':
      progress(0.1, 'Installation de Java (authentification système)…');
      await aptInstall('apt-get update -y; apt-get install -y openjdk-21-jdk || apt-get install -y default-jdk', log);
      progress(1, 'Java installé');
      return {};
    case 'dotnet':
      progress(0.1, 'Installation du SDK .NET…');
      await aptInstall('apt-get update -y; apt-get install -y dotnet-sdk-8.0 || apt-get install -y dotnet-sdk-9.0', log);
      progress(1, 'SDK .NET installé');
      return {};
    case 'squashfs':
      progress(0.1, 'Installation de squashfs-tools…');
      await aptInstall('apt-get update -y; apt-get install -y squashfs-tools', log);
      progress(1, 'squashfs-tools installé');
      return {};
    case 'oletools': {
      const py = E.which('python3') || E.which('python');
      if (!py) throw new Error('python3 est introuvable.');
      progress(0.1, 'Installation d’oletools (pip)…');
      const r = await E.run(py, ['-m', 'pip', 'install', '--disable-pip-version-check', '--target', path.join(dataDir, 'tools', 'pylib'), 'oletools'], { onLine: log, timeoutMs: 10 * 60 * 1000 });
      if (r.code !== 0) throw new Error('pip a échoué (voir le journal).');
      progress(1, 'oletools installé');
      return {};
    }
    case 'binutils':
      progress(0.1, 'Installation de binutils…');
      await aptInstall('apt-get update -y; apt-get install -y binutils', log);
      progress(1, 'binutils installé');
      return {};
    case 'upx':
      progress(0.1, 'Installation de upx…');
      await aptInstall('apt-get update -y; apt-get install -y upx-ucl', log);
      progress(1, 'upx installé');
      return {};
    case 'p7zip':
      progress(0.1, 'Installation de p7zip…');
      await aptInstall('apt-get update -y; apt-get install -y p7zip-full', log);
      progress(1, 'p7zip installé');
      return {};
    default:
      throw new Error('Outil inconnu.');
  }
}

function removeTool(id, { dataDir, cfg }) {
  const rm = (p) => fs.rmSync(p, { recursive: true, force: true });
  if (id === 'cfr') rm(path.join(dataDir, 'tools', 'cfr.jar'));
  else if (id === 'jadx') rm(path.join(dataDir, 'tools', 'jadx'));
  else if (id === 'ilspy') rm(path.join(dataDir, 'tools', 'ilspy'));
  else if (id === 'oletools') rm(path.join(dataDir, 'tools', 'pylib'));
  else if (id === 'ghidra') {
    const g = G.findGhidra(dataDir, cfg.ghidraDir);
    if (!g || !g.startsWith(path.join(dataDir, 'ghidra'))) throw new Error('Cette installation de Ghidra n’a pas été faite par l’application : supprimez-la à la main.');
    rm(g);
    if (cfg.ghidraDir === g) cfg.ghidraDir = '';
    return { cfgChanged: true };
  } else throw new Error('Cet outil ne peut pas être retiré ici.');
  return {};
}

/* ------------------------------------------------------------------ */
/*  Plugins (extensions) Ghidra                                        */
/* ------------------------------------------------------------------ */
const CATALOG = [
  { id: 'wasm', name: 'WebAssembly', desc: 'Charge et décompile les modules .wasm.', repo: 'nneonneo/ghidra-wasm-plugin' },
  { id: 'golang', name: 'Go Analyzer', desc: 'Récupère les noms de fonctions et de types des binaires Go.', repo: 'mooncat-greenpy/Ghidra_GolangAnalyzerExtension' },
  { id: 'kaiju', name: 'Kaiju (CERT/CC)', desc: 'Analyses supplémentaires : recherche de fonctions, similarité de code.', repo: 'CERTCC/kaiju' },
  { id: 'ghidrathon', name: 'Ghidrathon', desc: 'Scripts Python 3 dans Ghidra.', repo: 'mandiant/Ghidrathon' },
];

const extRoot = (gdir) => path.join(gdir, 'Ghidra', 'Extensions');

function readProps(file) {
  const o = {};
  try {
    for (const l of fs.readFileSync(file, 'utf8').split('\n')) {
      const m = /^([\w.]+)\s*=\s*(.*)$/.exec(l.trim());
      if (m) o[m[1]] = m[2];
    }
  } catch {}
  return o;
}

function listPlugins(gdir) {
  if (!gdir) return { installed: [], bundled: [], catalog: CATALOG, writable: false };
  const root = extRoot(gdir);
  const installed = [];
  try {
    for (const d of fs.readdirSync(root, { withFileTypes: true })) {
      if (!d.isDirectory()) continue;
      const p = readProps(path.join(root, d.name, 'extension.properties'));
      if (p.name || fs.existsSync(path.join(root, d.name, 'extension.properties'))) installed.push({ dir: d.name, name: p.name || d.name, version: p.version || '', description: p.description || '' });
    }
  } catch {}
  const bundled = [];
  try {
    const bdir = path.join(gdir, 'Extensions', 'Ghidra');
    for (const f of fs.readdirSync(bdir)) {
      if (!/\.zip$/i.test(f)) continue;
      const name = f.replace(/\.zip$/i, '').split('_').slice(4).join('_') || f;
      bundled.push({ file: path.join(bdir, f), name, installed: installed.some((i) => i.dir.toLowerCase() === name.toLowerCase() || i.name.toLowerCase() === name.toLowerCase()) });
    }
  } catch {}
  let writable = true;
  try { fs.mkdirSync(root, { recursive: true }); fs.accessSync(root, fs.constants.W_OK); } catch { writable = false; }
  return { installed, bundled, catalog: CATALOG, writable };
}

async function installPluginZip(gdir, zipPath, log) {
  if (!gdir) throw new Error('Installez Ghidra d’abord.');
  const root = extRoot(gdir);
  try { fs.mkdirSync(root, { recursive: true }); fs.accessSync(root, fs.constants.W_OK); }
  catch { throw new Error(`Le dossier ${root} n’est pas modifiable. Utilisez le bouton « Installer Ghidra » de l’onglet Outils (installation dans le dossier de l’application).`); }
  const names = [];
  const r = await E.run('unzip', ['-Z1', zipPath], { onLine: (l) => names.push(l) });
  if (r.code !== 0) throw new Error('Archive illisible.');
  if (names.some((n) => n.startsWith('/') || n.split('/').includes('..'))) throw new Error('Archive refusée (chemins dangereux).');
  const prop = names.find((n) => /^[^/]+\/extension\.properties$/.test(n));
  if (!prop) throw new Error('Ce zip n’est pas une extension Ghidra (extension.properties introuvable). Si c’est un zip qui en contient d’autres, décompressez-le d’abord.');
  const top = prop.split('/')[0];
  fs.rmSync(path.join(root, top), { recursive: true, force: true });
  const u = await E.run('unzip', ['-q', '-o', zipPath, '-d', root], { onLine: log });
  if (u.code !== 0) throw new Error('Décompression de l’extension échouée.');
  const p = readProps(path.join(root, top, 'extension.properties'));
  const need = p.version || '';
  const gv = G.ghidraVersion(gdir);
  log(`Extension « ${p.name || top} » ${need} installée.`);
  if (need && gv && !need.startsWith(gv.split('.').slice(0, 2).join('.')) && !need.includes('@')) log(`Attention : l’extension vise Ghidra ${need}, votre version est ${gv}. Elle peut être ignorée.`);
  return top;
}

async function installPluginUrl(gdir, url, log, progress) {
  if (!/^https:\/\//.test(url)) throw new Error('Seules les adresses https:// sont acceptées.');
  const tmp = path.join(os.tmpdir(), `gd-plugin-${Date.now()}.zip`);
  progress(0.1, 'Téléchargement du plugin…');
  await E.download(url, tmp, log, 'plugin');
  try {
    progress(0.7, 'Installation…');
    return await installPluginZip(gdir, tmp, log);
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

async function installCatalog(gdir, id, log, progress) {
  const c = CATALOG.find((x) => x.id === id);
  if (!c) throw new Error('Plugin inconnu.');
  if (!gdir) throw new Error('Installez Ghidra d’abord.');
  progress(0.05, `Recherche de ${c.name}…`);
  const rel = await fetch(`https://api.github.com/repos/${c.repo}/releases?per_page=15`, { headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'ghidra-drop' } });
  if (!rel.ok) throw new Error(`GitHub a répondu ${rel.status}. Téléchargez le .zip à la main depuis github.com/${c.repo}/releases et utilisez « Installer un fichier .zip ».`);
  const releases = await rel.json();
  const gv = G.ghidraVersion(gdir);
  const zips = [];
  for (const r of releases) for (const a of r.assets || []) if (/\.zip$/i.test(a.name) && !/source|src/i.test(a.name)) zips.push({ a, rel: r.tag_name });
  if (!zips.length) throw new Error(`Aucun .zip dans les versions de ${c.repo}. Ce plugin se compile depuis les sources : voir github.com/${c.repo}.`);
  const pick = zips.find((z) => gv && z.a.name.includes(gv)) || zips.find((z) => gv && z.a.name.includes(gv.split('.').slice(0, 2).join('.'))) || zips[0];
  log(`Version choisie : ${pick.a.name} (${pick.rel})${gv && !pick.a.name.includes(gv.split('.').slice(0, 2).join('.')) ? ' — pas de build pour Ghidra ' + gv + ', essai avec la plus récente' : ''}`);
  return installPluginUrl(gdir, pick.a.browser_download_url, log, progress);
}

function removePlugin(gdir, dir) {
  if (!gdir) throw new Error('Ghidra introuvable.');
  if (!dir || dir.includes('/') || dir.includes('..')) throw new Error('Nom invalide.');
  const p = path.join(extRoot(gdir), dir);
  try { fs.accessSync(extRoot(gdir), fs.constants.W_OK); } catch { throw new Error('Dossier non modifiable.'); }
  fs.rmSync(p, { recursive: true, force: true });
}

module.exports = { listTools, installTool, removeTool, listPlugins, installPluginZip, installPluginUrl, installCatalog, removePlugin };
