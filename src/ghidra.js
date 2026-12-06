// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Détection / installation de Ghidra et lancement de l'analyse en mode « headless ».
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn, spawnSync } = require('child_process');
const RT = require('./runtime');

const isGhidraDir = (d) => {
  try {
    return !!d && fs.existsSync(path.join(d, 'support', RT.script('analyzeHeadless')));
  } catch {
    return false;
  }
};

function ghidraVersion(dir) {
  try {
    const p = fs.readFileSync(path.join(dir, 'Ghidra', 'application.properties'), 'utf8');
    return /application\.version=(.+)/.exec(p)?.[1]?.trim() || '';
  } catch {
    return '';
  }
}

function subdirs(d) {
  try {
    return fs.readdirSync(d, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => path.join(d, e.name));
  } catch {
    return [];
  }
}

/** Cherche une installation de Ghidra. Renvoie le dossier ou ''. */
function findGhidra(userDir, configured) {
  const cands = [];
  if (configured) cands.push(configured);
  if (RT.ghidraDir()) cands.push(RT.ghidraDir());
  if (process.env.GHIDRA_INSTALL_DIR) cands.push(process.env.GHIDRA_INSTALL_DIR);
  cands.push(...subdirs(path.join(userDir, 'ghidra')).reverse());
  for (const root of ['/opt', '/usr/share', '/usr/local', '/usr/lib', os.homedir(), path.join(os.homedir(), 'Downloads'), path.join(os.homedir(), 'Applications')]) {
    cands.push(...subdirs(root).filter((d) => /ghidra/i.test(path.basename(d))).sort().reverse());
  }
  for (const bin of ['ghidraRun', 'ghidra', 'analyzeHeadless']) {
    const r = spawnSync(RT.WIN ? 'where' : 'which', [bin], { encoding: 'utf8' });
    if (r.status === 0 && r.stdout.trim()) {
      try {
        let real = fs.realpathSync(r.stdout.trim().split(/\r?\n/)[0]);
        for (let i = 0; i < 3; i++) {
          real = path.dirname(real);
          cands.push(real);
        }
      } catch {}
    }
  }
  for (const c of cands) {
    if (isGhidraDir(c)) return c;
    // un dossier qui contient le vrai dossier ghidra_x.y_PUBLIC
    for (const s of subdirs(c)) if (isGhidraDir(s)) return s;
  }
  return '';
}

function parseJava(cmd) {
  try {
    const r = spawnSync(cmd, ['-version'], { encoding: 'utf8', timeout: 8000 });
    const txt = `${r.stderr || ''}${r.stdout || ''}`;
    // java : « openjdk version "21.0.1" » ; javac : « javac 21.0.1 »
    const m = /version "(\d+)(?:\.(\d+))?/.exec(txt) || /^javac (\d+)(?:\.(\d+))?/m.exec(txt);
    if (!m) return null;
    let major = Number(m[1]);
    if (major === 1) major = Number(m[2]);
    return { major, line: txt.split('\n').find((l) => /version|^javac/.test(l))?.trim() || '' };
  } catch {
    return null;
  }
}

/** Java (pour lancer Ghidra) et javac (pour compiler le script d'export). */
function findJava(javaHome) {
  const homes = [javaHome, RT.jdkHome(), process.env.JAVA_HOME].filter(Boolean);
  const tryBin = (name) => {
    for (const h of homes) {
      const p = path.join(h, 'bin', RT.exe(name));
      if (fs.existsSync(p)) return p;
    }
    return name;
  };
  const java = parseJava(tryBin('java'));
  const javac = parseJava(tryBin('javac'));
  return { java, javac, home: homes[0] || '' };
}

const requiredJava = (ver) => {
  const [maj, min] = String(ver || '11.3').split('.').map(Number);
  return maj > 11 || (maj === 11 && min >= 2) ? 21 : 17;
};

/** Télécharge la dernière version de Ghidra (GitHub) et la décompresse dans destDir. */
async function installGhidra(destDir, onProgress, log) {
  fs.mkdirSync(destDir, { recursive: true });
  onProgress(0, 'Recherche de la dernière version…');
  const rel = await fetch('https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest', {
    headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'ghidra-drop' },
  });
  if (!rel.ok) throw new Error(`GitHub a répondu ${rel.status}. Téléchargez Ghidra à la main sur ghidra-sre.org et choisissez le dossier.`);
  const j = await rel.json();
  const asset = (j.assets || []).find((a) => /^ghidra_.*_PUBLIC_.*\.zip$/.test(a.name));
  if (!asset) throw new Error('Archive Ghidra introuvable dans la dernière version.');
  log(`Téléchargement de ${asset.name} (${(asset.size / 1048576).toFixed(0)} Mo)…`);

  const zipPath = path.join(destDir, asset.name);
  const res = await fetch(asset.browser_download_url, { headers: { 'User-Agent': 'ghidra-drop' } });
  if (!res.ok || !res.body) throw new Error(`Téléchargement refusé (${res.status}).`);
  const total = Number(res.headers.get('content-length')) || asset.size;
  const ws = fs.createWriteStream(zipPath);
  let got = 0;
  const reader = res.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    got += value.length;
    if (!ws.write(value)) await new Promise((r) => ws.once('drain', r));
    onProgress((got / total) * 0.85, `Téléchargement ${(got / 1048576).toFixed(0)} / ${(total / 1048576).toFixed(0)} Mo`);
  }
  await new Promise((r) => ws.end(r));

  onProgress(0.88, 'Décompression…');
  await new Promise((resolve, reject) => {
    const p = spawn('unzip', ['-q', '-o', zipPath, '-d', destDir]);
    let err = '';
    p.stderr.on('data', (d) => (err += d));
    p.on('error', () => reject(new Error('La commande « unzip » est introuvable (sudo apt install unzip).')));
    p.on('close', (c) => (c === 0 ? resolve() : reject(new Error('Décompression échouée : ' + err.trim()))));
  });
  fs.rmSync(zipPath, { force: true });
  const dir = subdirs(destDir).find(isGhidraDir);
  if (!dir) throw new Error('Ghidra décompressé mais dossier introuvable.');
  try {
    fs.chmodSync(path.join(dir, 'support', 'analyzeHeadless'), 0o755);
    fs.chmodSync(path.join(dir, 'support', 'launch.sh'), 0o755);
  } catch {}
  onProgress(1, 'Ghidra installé');
  return dir;
}

/** Les permissions d'exécution se perdent souvent (zip, copie, paquet) : on les rétablit pour Ghidra, son décompilateur et le JDK. */
function fixPermissions(ghidraDir, javaHome) {
  const x = (f) => { try { fs.chmodSync(f, 0o755); } catch {} };
  const tree = (d, re, depth = 0) => {
    if (depth > 8) return;
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const f = path.join(d, e.name);
      if (e.isDirectory()) tree(f, re, depth + 1); else if (re.test(e.name)) x(f);
    }
  };
  try { tree(path.join(ghidraDir, 'support'), /\.sh$|^analyzeHeadless$|^launch\.sh$/); } catch {}
  try { tree(path.join(ghidraDir, 'Ghidra', 'Features', 'Decompiler', 'os'), /./); } catch {}
  try { tree(path.join(ghidraDir, 'GPL'), /^(demangler_gnu.*|[a-z_]+)$/); } catch {}
  if (javaHome) { try { tree(path.join(javaHome, 'bin'), /./); } catch {} }
}

/**
 * Lance analyzeHeadless sur un fichier. Renvoie { child, done: Promise<{code}> }.
 * onLine(line) est appelé pour chaque ligne de sortie.
 */
function runAnalysis({ ghidraDir, file, projectDir, projectName, scriptDir, outDir, timeoutSec, funcTimeout, javaHome }, onLine) {
  fs.mkdirSync(projectDir, { recursive: true });
  fs.mkdirSync(outDir, { recursive: true });
  const bin = path.join(ghidraDir, 'support', RT.script('analyzeHeadless'));
  if (!RT.WIN) fixPermissions(ghidraDir, javaHome);
  const args = [
    projectDir, projectName,
    '-import', file,
    '-scriptPath', scriptDir,
    '-postScript', 'ExportDecompiled.java', outDir, String(funcTimeout || 60),
    '-deleteProject',
    '-analysisTimeoutPerFile', String(timeoutSec || 900),
  ];
  const env = { ...process.env };
  if (javaHome) {
    env.JAVA_HOME = javaHome;
    env.PATH = `${path.join(javaHome, 'bin')}${path.delimiter}${env.PATH || ''}`;
  }
  const child = spawn(bin, args, { env, detached: !RT.WIN, shell: RT.WIN, stdio: ['ignore', 'pipe', 'pipe'] });
  const feed = (stream) => {
    let buf = '';
    stream.setEncoding('utf8');
    stream.on('data', (d) => {
      buf += d;
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i).replace(/\r$/, '');
        buf = buf.slice(i + 1);
        if (line.trim()) onLine(line);
      }
    });
    stream.on('end', () => buf.trim() && onLine(buf.trim()));
  };
  feed(child.stdout);
  feed(child.stderr);
  const done = new Promise((resolve) => {
    child.on('error', (e) => {
      onLine(`ERREUR: ${e.message}`);
      resolve({ code: -1 });
    });
    child.on('close', (code, signal) => resolve({ code: code ?? -1, signal }));
  });
  return { child, done };
}

function killTree(child) {
  if (RT.WIN) {
    try { spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F']); } catch {}
    return;
  }
  try {
    process.kill(-child.pid, 'SIGTERM');
  } catch {
    try { child.kill('SIGTERM'); } catch {}
  }
  setTimeout(() => {
    try { process.kill(-child.pid, 'SIGKILL'); } catch {}
  }, 4000).unref();
}

module.exports = { findGhidra, isGhidraDir, ghidraVersion, findJava, requiredJava, installGhidra, runAnalysis, killTree };
