// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Moteurs d'analyse autres que Ghidra : chaque moteur remplit un dossier de sortie puis
// on en tire une liste d'« entrées » (fichier ou fonction + code) affichée par l'interface.
const fs = require('./fsx');
const os = require('os');
const path = require('path');
const { spawn, spawnSync } = require('child_process');
const RT = require('./runtime');

/* ------------------------------------------------------------------ */
/*  Langages / fichiers texte                                          */
/* ------------------------------------------------------------------ */
const LANGS = {
  js: 'JavaScript', mjs: 'JavaScript', cjs: 'JavaScript', jsx: 'JavaScript', ts: 'TypeScript', tsx: 'TypeScript',
  c: 'C', h: 'C / C++', cpp: 'C++', cc: 'C++', cxx: 'C++', hpp: 'C++', hh: 'C++', hxx: 'C++', ino: 'C++',
  cs: 'C#', vb: 'Visual Basic', java: 'Java', kt: 'Kotlin', kts: 'Kotlin', scala: 'Scala', groovy: 'Groovy',
  swift: 'Swift', m: 'Objective-C', mm: 'Objective-C++', go: 'Go', rs: 'Rust', zig: 'Zig', d: 'D', nim: 'Nim',
  py: 'Python', rb: 'Ruby', php: 'PHP', pl: 'Perl', lua: 'Lua', r: 'R', dart: 'Dart', gd: 'GDScript',
  sh: 'Shell', bash: 'Shell', zsh: 'Shell', ps1: 'PowerShell', bat: 'Batch', cmd: 'Batch',
  asm: 'Assembleur', s: 'Assembleur', html: 'HTML', htm: 'HTML', css: 'CSS', scss: 'SCSS', vue: 'Vue', svelte: 'Svelte',
  json: 'JSON', xml: 'XML', yml: 'YAML', yaml: 'YAML', toml: 'TOML', ini: 'INI', cfg: 'Config', md: 'Markdown', txt: 'Texte',
  sql: 'SQL', gradle: 'Gradle', cmake: 'CMake', mk: 'Makefile', smali: 'Smali', jsonc: 'JSON', lock: 'Lock',
};
const HASH_COMMENT = new Set(['py', 'rb', 'sh', 'bash', 'zsh', 'pl', 'r', 'yml', 'yaml', 'toml', 'ini', 'cfg', 'mk', 'cmake', 'ps1', 'gd', 'nim']);
const extOf = (f) => path.extname(f).slice(1).toLowerCase();
const langOf = (f) => LANGS[extOf(f)] || '';
const hashComment = (f) => HASH_COMMENT.has(extOf(f));

function looksText(buf) {
  if (!buf.length) return true;
  let bad = 0;
  for (const b of buf) if (b === 0 || (b < 7) || (b > 13 && b < 32 && b !== 27)) bad++;
  return bad / buf.length < 0.01;
}

let beautifier = null;
function maybeBeautify(file, text) {
  const e = extOf(file);
  if (!['js', 'mjs', 'cjs', 'css', 'html', 'htm'].includes(e)) return text;
  if (text.length < 2000 || text.length > 1500000) return text;
  const lines = text.split('\n').length;
  if (text.length / lines < 160) return text; // pas minifié
  try {
    beautifier = beautifier || require('js-beautify');
    const fn = e === 'css' ? beautifier.css : e.startsWith('htm') ? beautifier.html : beautifier.js;
    return fn(text, { indent_size: 2 });
  } catch {
    return text;
  }
}

/**
 * Parcourt un dossier et renvoie les fichiers texte sous forme d'entrées.
 * @returns {{entries: object[], skipped: number, total: number}}
 */
function collectTextFiles(root, { exclude = [/(^|\/)node_modules(\/|$)/, /(^|\/)\.git(\/|$)/], maxFiles = 4000, maxFile = 2 * 1024 * 1024, maxTotal = 80 * 1024 * 1024, onFile } = {}) {
  const entries = [];
  let skipped = 0, total = 0, bytes = 0;
  const walk = (dir) => {
    let names;
    try { names = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    names.sort((a, b) => a.name.localeCompare(b.name));
    for (const d of names) {
      const full = path.join(dir, d.name);
      const rel = path.relative(root, full).split(path.sep).join('/');
      if (exclude.some((r) => r.test(rel))) { skipped++; continue; }
      if (d.isSymbolicLink()) continue;
      if (d.isDirectory()) { walk(full); continue; }
      if (!d.isFile()) continue;
      total++;
      if (entries.length >= maxFiles || bytes > maxTotal) { skipped++; continue; }
      let st;
      try { st = fs.statSync(full); } catch { continue; }
      if (st.size > maxFile) { skipped++; continue; }
      let buf;
      try { buf = fs.readFileSync(full); } catch { continue; }
      const known = !!LANGS[extOf(d.name)];
      if (!known && !looksText(buf.subarray(0, 4096))) continue;
      if (known && !looksText(buf.subarray(0, 4096))) continue;
      const code = maybeBeautify(d.name, buf.toString('utf8'));
      bytes += buf.length;
      entries.push({ name: rel, addr: langOf(d.name) || '', size: st.size, sig: rel, ext: false, thunk: false, ok: true, lang: extOf(d.name), code });
      if (onFile) onFile(entries.length);
    }
  };
  walk(root);
  return { entries, skipped, total };
}

/* ------------------------------------------------------------------ */
/*  Sous-processus suivis (annulables)                                 */
/* ------------------------------------------------------------------ */
function run(cmd, args, { cwd, env, onLine, onChild, timeoutMs = 20 * 60 * 1000 } = {}) {
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(cmd, args, { cwd, env: env || process.env, detached: !RT.WIN, shell: RT.WIN && /\.(bat|cmd)$/i.test(cmd), stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (e) {
      return resolve({ code: -1, error: e.message });
    }
    if (onChild) onChild(child);
    const timer = setTimeout(() => { try { process.kill(-child.pid, 'SIGKILL'); } catch {} }, timeoutMs);
    const feed = (s) => {
      let buf = '';
      s.setEncoding('utf8');
      s.on('data', (d) => {
        buf += d;
        let i;
        while ((i = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, i).replace(/\r$/, '');
          buf = buf.slice(i + 1);
          if (line.trim() && onLine) onLine(line);
        }
      });
      s.on('end', () => buf.trim() && onLine && onLine(buf.trim()));
    };
    feed(child.stdout);
    feed(child.stderr);
    child.on('error', (e) => { clearTimeout(timer); onLine && onLine('ERREUR: ' + e.message); resolve({ code: -1, error: e.message }); });
    child.on('close', (code, signal) => { clearTimeout(timer); resolve({ code: code ?? -1, signal }); });
  });
}

const which = (bin) => {
  const r = spawnSync(process.platform === 'win32' ? 'where' : 'which', [bin], { encoding: 'utf8' });
  return r.status === 0 ? r.stdout.trim().split(/\r?\n/)[0] : '';
};

/* ------------------------------------------------------------------ */
/*  Outils téléchargés à la demande (CFR, jadx)                        */
/* ------------------------------------------------------------------ */
const CFR_URL = 'https://repo1.maven.org/maven2/org/benf/cfr/0.152/cfr-0.152.jar';

async function download(url, dest, log, label) {
  const res = await fetch(url, { headers: { 'User-Agent': 'ghidra-drop', Accept: 'application/octet-stream' } });
  if (!res.ok || !res.body) throw new Error(`Téléchargement de ${label} refusé (${res.status}).`);
  const total = Number(res.headers.get('content-length')) || 0;
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const tmp = dest + '.part';
  const ws = fs.createWriteStream(tmp);
  const reader = res.body.getReader();
  let got = 0, lastLog = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    got += value.length;
    if (!ws.write(value)) await new Promise((r) => ws.once('drain', r));
    if (total && got - lastLog > total * 0.2) { lastLog = got; log(`Téléchargement de ${label} : ${Math.round((got / total) * 100)} %`); }
  }
  await new Promise((r) => ws.end(r));
  fs.renameSync(tmp, dest);
}

async function ensureCfr(dataDir, log) {
  if (RT.cfrJar()) return RT.cfrJar();
  const jar = path.join(dataDir, 'tools', 'cfr.jar');
  if (fs.existsSync(jar) && fs.statSync(jar).size > 100000) return jar;
  log('Téléchargement du décompilateur Java CFR (≈2 Mo)…');
  await download(CFR_URL, jar, log, 'CFR');
  return jar;
}

async function ensureJadx(dataDir, log) {
  if (RT.jadxBin()) return RT.jadxBin();
  const dir = path.join(dataDir, 'tools', 'jadx');
  const bin = path.join(dir, 'bin', 'jadx');
  if (fs.existsSync(bin)) return bin;
  const sys = which('jadx');
  if (sys) return sys;
  log('Téléchargement de jadx (décompilateur Android, ≈30 Mo)…');
  const rel = await fetch('https://api.github.com/repos/skylot/jadx/releases/latest', { headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'ghidra-drop' } });
  if (!rel.ok) throw new Error(`GitHub a répondu ${rel.status} (jadx). Installez jadx à la main (sudo apt install jadx).`);
  const asset = ((await rel.json()).assets || []).find((a) => /^jadx-[\d.]+\.zip$/.test(a.name));
  if (!asset) throw new Error('Archive jadx introuvable.');
  const zip = path.join(dataDir, 'tools', asset.name);
  await download(asset.browser_download_url, zip, log, 'jadx');
  fs.mkdirSync(dir, { recursive: true });
  const r = spawnSync('unzip', ['-q', '-o', zip, '-d', dir], { encoding: 'utf8' });
  fs.rmSync(zip, { force: true });
  if (r.status !== 0) throw new Error('Décompression de jadx échouée : ' + (r.stderr || r.error?.message || ''));
  fs.chmodSync(bin, 0o755);
  return bin;
}

let DATA_DIR = '';
function init({ dataDir }) { DATA_DIR = dataDir; }
function findIlspy() {
  if (RT.ilspyBin()) return RT.ilspyBin();
  const local = DATA_DIR && path.join(DATA_DIR, 'tools', 'ilspy', 'ilspycmd');
  if (local && fs.existsSync(local)) return local;
  return which('ilspycmd');
}

function toolsStatus(dataDir) {
  return {
    cfr: !!RT.cfrJar() || fs.existsSync(path.join(dataDir, 'tools', 'cfr.jar')),
    jadx: !!RT.jadxBin() || fs.existsSync(path.join(dataDir, 'tools', 'jadx', 'bin', 'jadx')) || !!which('jadx'),
    ilspy: !!findIlspy(),
    python: !!which('python3'),
    sevenZip: !!(which('7zz') || which('7z') || which('7za')),
    squashfs: !!which('unsquashfs'),
  };
}

/* ------------------------------------------------------------------ */
/*  ASAR (applications Electron)                                       */
/* ------------------------------------------------------------------ */
async function extractAsar(file, outDir, { skipNodeModules = true, onFile } = {}) {
  const fd = fs.openSync(file, 'r');
  try {
    const head = Buffer.alloc(16);
    fs.readSync(fd, head, 0, 16, 0);
    const headerSize = head.readUInt32LE(4);
    const jsonLen = head.readUInt32LE(12);
    if (head.readUInt32LE(0) !== 4 || jsonLen <= 0 || jsonLen > headerSize) throw new Error('Archive .asar invalide.');
    const jb = Buffer.alloc(jsonLen);
    fs.readSync(fd, jb, 0, jsonLen, 16);
    const tree = JSON.parse(jb.toString('utf8'));
    const base = 8 + headerSize;
    const unpackedDir = file + '.unpacked';
    let count = 0, skipped = 0;
    const native = [];
    const walk = async (node, rel) => {
      for (const [name, n] of Object.entries(node.files || {})) {
        const r = rel ? rel + '/' + name : name;
        if (name.includes('..') || name.includes('/') || name.includes('\0')) continue;
        if (n.files) {
          if (skipNodeModules && name === 'node_modules') { skipped++; continue; }
          await walk(n, r);
          continue;
        }
        if (n.link !== undefined) continue; // lien symbolique dans l'archive
        const dest = path.join(outDir, r);
        fs.mkdirSync(path.dirname(dest), { recursive: true });
        if (/\.node$/.test(name)) native.push(r);
        if (n.unpacked) {
          try { fs.copyFileSync(path.join(unpackedDir, r), dest); count++; } catch { skipped++; }
        } else {
          const size = Number(n.size) || 0;
          const off = Number(n.offset);
          if (size > 40 * 1024 * 1024 || !Number.isFinite(off)) { skipped++; continue; }
          const buf = Buffer.alloc(size);
          if (size) fs.readSync(fd, buf, 0, size, base + off);
          fs.writeFileSync(dest, buf);
          count++;
        }
        if (count % 100 === 0) {
          if (onFile) onFile(count);
          await new Promise((r) => setImmediate(r)); // laisse respirer le processus principal
        }
      }
    };
    await walk(tree, '');
    return { count, skipped, native };
  } finally {
    fs.closeSync(fd);
  }
}

/* ------------------------------------------------------------------ */
/*  Exécution d'un moteur                                              */
/*  ctx : { out, dataDir, log, progress(p, step), track(child), cfg }   */
/*  Renvoie { entries, meta, note?, children? }                        */
/* ------------------------------------------------------------------ */
const ENGINES = {
  // ---- fichier ou dossier de code source (JS, C, C++, Python…) ----
  async source(j, ctx) {
    ctx.progress(0.2, 'Lecture du code source…');
    const isDir = fs.statSync(j.path).isDirectory();
    const res = isDir
      ? collectTextFiles(j.path, { onFile: (n) => ctx.progress(0.2 + Math.min(0.7, n / 5000), `${n} fichiers lus`) })
      : { entries: [], skipped: 0 };
    let entries = res.entries;
    if (!isDir) {
      const buf = fs.readFileSync(j.path);
      entries = [{ name: j.name, addr: langOf(j.name) || 'Texte', size: buf.length, sig: j.name, ext: false, thunk: false, ok: true, lang: extOf(j.name), code: maybeBeautify(j.name, buf.toString('utf8')) }];
    }
    return { entries, skipped: res.skipped, meta: { format: isDir ? 'Dossier' : langOf(j.name) || 'Texte', language: 'source', compiler: '', imageBase: '', pointerSize: 0 } };
  },

  // ---- Electron : app.asar -> fichiers JS lisibles ----
  async asar(j, ctx) {
    const dir = path.join(ctx.out, 'files');
    fs.mkdirSync(dir, { recursive: true });
    ctx.progress(0.1, 'Extraction de l’archive .asar…');
    const r = await extractAsar(j.path, dir, { onFile: (n) => ctx.progress(0.1 + Math.min(0.4, n / 3000), `${n} fichiers extraits`) });
    ctx.log(`${r.count} fichiers extraits${r.skipped ? ` (${r.skipped} ignorés : node_modules / trop gros)` : ''}`);
    if (r.native.length) ctx.log(`Modules natifs (.node) à analyser séparément avec Ghidra : ${r.native.slice(0, 8).join(', ')}`);
    ctx.progress(0.55, 'Lecture et mise en forme du code JavaScript…');
    const res = collectTextFiles(dir, { exclude: [] });
    // package.json et fichier principal en tête
    res.entries.sort((a, b) => (b.name === 'package.json') - (a.name === 'package.json') || a.name.localeCompare(b.name));
    return { entries: res.entries, skipped: r.skipped + res.skipped, meta: { format: 'Application Electron (app.asar)', language: 'JavaScript', compiler: '', imageBase: '', pointerSize: 0 }, native: r.native };
  },

  // ---- Java : .jar / .class avec CFR ----
  async java(j, ctx) {
    ctx.progress(0.05, 'Préparation de CFR…');
    const jar = await ensureCfr(ctx.dataDir, ctx.log);
    const out = path.join(ctx.out, 'java');
    fs.mkdirSync(out, { recursive: true });
    ctx.progress(0.15, 'Décompilation Java (CFR)…');
    const env = ctx.javaEnv();
    const r = await run(env.java, ['-jar', jar, j.path, '--outputdir', out, '--silent', 'true'], { env: env.env, onLine: (l) => ctx.log(l), onChild: ctx.track });
    if (r.code !== 0 && !fs.readdirSync(out).length) throw new Error('CFR a échoué (voir le journal).');
    ctx.progress(0.8, 'Lecture des sources Java…');
    const res = collectTextFiles(out, { exclude: [] });
    return { entries: res.entries, skipped: res.skipped, meta: { format: 'Java (CFR)', language: 'Java', compiler: 'CFR 0.152', imageBase: '', pointerSize: 0 } };
  },

  // ---- Android : .apk / .dex avec jadx ----
  async jadx(j, ctx) {
    ctx.progress(0.05, 'Préparation de jadx…');
    const bin = await ensureJadx(ctx.dataDir, ctx.log);
    const out = path.join(ctx.out, 'android');
    fs.mkdirSync(out, { recursive: true });
    ctx.progress(0.15, 'Décompilation Android (jadx)…');
    const env = ctx.javaEnv();
    const r = await run(bin, ['-d', out, '--no-debug-info', '--deobf', '-j', '2', j.path], { env: env.env, onLine: (l) => ctx.log(l), onChild: ctx.track });
    if (!fs.existsSync(out) || !fs.readdirSync(out).length) throw new Error('jadx a échoué (voir le journal).');
    ctx.progress(0.8, 'Lecture des sources…');
    const res = collectTextFiles(out, { exclude: [/(^|\/)\.git(\/|$)/] });
    return { entries: res.entries, skipped: res.skipped, meta: { format: 'Android (jadx)', language: 'Java', compiler: 'jadx', imageBase: '', pointerSize: 0 } };
  },

  // ---- Python : .pyc -> désassemblage ----
  async pyc(j, ctx) {
    const py = which('python3');
    if (!py) throw new Error('python3 est introuvable.');
    ctx.progress(0.2, 'Désassemblage du bytecode Python…');
    const script = [
      'import sys, marshal, dis, io',
      'data = open(sys.argv[1], "rb").read()',
      'code = marshal.loads(data[16:])',
      'buf = io.StringIO()',
      'dis.dis(code, file=buf)',
      'sys.stdout.write(buf.getvalue())',
    ].join('\n');
    const out = [];
    const r = await run(py, ['-I', '-c', script, j.path], { onLine: (l) => out.push(l), onChild: ctx.track });
    const text = out.join('\n');
    if (r.code !== 0) throw new Error('Désassemblage impossible : ' + (out.slice(-2).join(' ') || 'version de bytecode incompatible avec le python3 installé.'));
    return { entries: [{ name: j.name + '.dis', addr: 'bytecode', size: text.length, sig: 'dis', ext: false, thunk: false, ok: true, lang: 'asm', code: text }], skipped: 0, meta: { format: 'Python bytecode (dis)', language: 'Python', compiler: py, imageBase: '', pointerSize: 0 }, note: 'Le .pyc est désassemblé (instructions), pas reconverti en .py : utilisez decompyle3 / pycdc pour retrouver le source.' };
  },

  // ---- .NET : ilspycmd (si installé) ----
  async dotnet(j, ctx) {
    const bin = findIlspy();
    if (!bin) throw new Error('ILSpy est introuvable : installez-le dans l’onglet Outils.');
    const out = path.join(ctx.out, 'cs');
    fs.mkdirSync(out, { recursive: true });
    ctx.progress(0.15, 'Décompilation .NET (ILSpy)…');
    await run(bin, ['-p', '-o', out, j.path], { env: { ...process.env, DOTNET_ROLL_FORWARD: 'Major', DOTNET_CLI_TELEMETRY_OPTOUT: '1' }, onLine: (l) => ctx.log(l), onChild: ctx.track });
    const res = collectTextFiles(out, { exclude: [] });
    if (!res.entries.length) throw new Error('ILSpy n’a produit aucun fichier.');
    return { entries: res.entries, skipped: res.skipped, meta: { format: '.NET (ILSpy)', language: 'C#', compiler: 'ilspycmd', imageBase: '', pointerSize: 0 } };
  },

  // ---- Archives : extraction, puis les binaires deviennent des analyses à part ----
  async archive(j, ctx) {
    const dir = path.join(ctx.dataDir, 'extract', j.id);
    fs.rmSync(dir, { recursive: true, force: true });
    fs.mkdirSync(dir, { recursive: true });
    ctx.progress(0.1, 'Extraction de l’archive…');
    const head = Buffer.alloc(8);
    const fd = fs.openSync(j.path, 'r'); fs.readSync(fd, head, 0, 8, 0); fs.closeSync(fd);
    let r;
    if (head.subarray(0, 4).toString('latin1') === '!<ar') r = await run('dpkg-deb', ['-x', j.path, dir], { onLine: ctx.log, onChild: ctx.track });
    else if (head[0] === 0x50 && head[1] === 0x4b) r = await run('unzip', ['-q', '-o', j.path, '-d', dir], { onLine: ctx.log, onChild: ctx.track });
    else if (head[0] === 0x37 && head[1] === 0x7a) r = await run(which('7zz') || which('7z') || '7z', ['x', '-y', '-o' + dir, j.path], { onLine: ctx.log, onChild: ctx.track });
    else r = await run('tar', ['-xf', j.path, '-C', dir, '--no-same-owner', '--no-same-permissions'], { onLine: ctx.log, onChild: ctx.track });
    if (r.code !== 0 && !fs.readdirSync(dir).length) throw new Error('Extraction impossible (voir le journal).');
    ctx.progress(0.6, 'Recherche des programmes à analyser…');
    const { detect } = require('./detect');
    const children = [];
    const sourceEntries = [];
    const walk = (d) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const full = path.join(d, e.name);
        if (e.isSymbolicLink()) continue;
        if (e.isDirectory()) { if (e.name !== 'node_modules') walk(full); continue; }
        if (!e.isFile() || children.length >= 40) continue;
        let det;
        try { det = detect(full); } catch { continue; }
        if (det.supported && !['source', 'text'].includes(det.kind)) children.push({ path: full, name: `${j.name} › ${path.relative(dir, full)}`, parent: j.id });
      }
    };
    walk(dir);
    // archive d'une app Electron portable : on garde le JavaScript, pas le moteur Chromium
    if (children.some((c) => /\.asar$/i.test(c.path))) {
      for (let i = children.length - 1; i >= 0; i--) if (!/\.(asar|node)$/i.test(children[i].path)) children.splice(i, 1);
    }
    const res = collectTextFiles(dir, { exclude: [/(^|\/)node_modules(\/|$)/] });
    sourceEntries.push(...res.entries);
    ctx.log(`${children.length} programme(s) ajouté(s) à la liste, ${sourceEntries.length} fichier(s) de code lisibles.`);
    return { entries: sourceEntries, skipped: res.skipped, children, meta: { format: 'Archive extraite', language: '', compiler: '', imageBase: '', pointerSize: 0 }, note: children.length ? `${children.length} programme(s) trouvé(s) dans l’archive : ils sont analysés séparément.` : '' };
  },
};


/* ------------------------------------------------------------------ */
/*  Applications JS « portables » : exe Electron (NSIS/7z), AppImage,   */
/*  dossiers portables, binaires pkg / nexe / Bun / Deno / SEA          */
/* ------------------------------------------------------------------ */
const sevenZip = () => which('7zz') || which('7z') || which('7za');

/** Cherche app.asar / resources/app dans un dossier extrait. */
function findApps(root, maxDepth = 8) {
  const asars = [], appDirs = [];
  const walk = (d, depth) => {
    let list;
    try { list = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of list) {
      const full = path.join(d, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (e.name === 'node_modules' || depth >= maxDepth) continue;
        if (e.name === 'app' && /^resources$/i.test(path.basename(d)) && fs.existsSync(path.join(full, 'package.json'))) { appDirs.push(full); continue; }
        walk(full, depth + 1);
      } else if (e.isFile() && /\.asar$/i.test(e.name) && !/^(default_app|electron)\.asar$/i.test(e.name)) asars.push(full);
    }
  };
  walk(root, 0);
  return { asars, appDirs };
}

async function unpack7z(file, root, ctx) {
  const z = sevenZip();
  if (!z) throw new Error('p7zip est introuvable : installez-le dans l’onglet Outils (« p7zip »).');
  ctx.progress(0.1, 'Ouverture de l’exécutable portable (7-Zip)…');
  await run(z, ['x', '-y', '-bd', '-o' + root, file], { onLine: ctx.log, onChild: ctx.track, timeoutMs: 15 * 60 * 1000 });
  // electron-builder cache l'application dans app-64.7z (ou app-32.7z) : on l'ouvre aussi
  for (let pass = 0; pass < 2; pass++) {
    const inner = [];
    const walk = (d, depth) => {
      let list;
      try { list = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
      for (const e of list) {
        const f = path.join(d, e.name);
        if (e.isDirectory() && depth < 4) walk(f, depth + 1);
        else if (e.isFile() && /\.7z$/i.test(e.name)) inner.push(f);
      }
    };
    walk(root, 0);
    if (!inner.length) break;
    for (const f of inner.slice(0, 4)) {
      ctx.progress(0.3 + pass * 0.1, `Extraction de ${path.basename(f)}…`);
      const dest = f.replace(/\.7z$/i, '_x');
      await run(z, ['x', '-y', '-bd', '-o' + dest, f], { onLine: ctx.log, onChild: ctx.track, timeoutMs: 15 * 60 * 1000 });
      fs.rmSync(f, { force: true });
    }
  }
}

/** AppImage : le système de fichiers squashfs est collé après l'exécutable ELF. */
async function unpackAppImage(file, root, ctx) {
  ctx.progress(0.1, 'Recherche du système de fichiers de l’AppImage…');
  const fd = fs.openSync(file, 'r');
  let offset = -1;
  try {
    const h = Buffer.alloc(64);
    fs.readSync(fd, h, 0, 64, 0);
    const is64 = h[4] === 2;
    const shoff = is64 ? Number(h.readBigUInt64LE(0x28)) : h.readUInt32LE(0x20);
    const shentsize = h.readUInt16LE(is64 ? 0x3a : 0x2e);
    const shnum = h.readUInt16LE(is64 ? 0x3c : 0x30);
    const end = Math.max(shoff + shentsize * shnum, 0);
    const size = fs.fstatSync(fd).size;
    // le squashfs commence après le runtime ELF : on valide chaque « hsqs » (version 4.0, taille de bloc cohérente)
    const probe = Buffer.alloc(Math.min(16 * 1024 * 1024, Math.max(0, size - end)));
    const n = fs.readSync(fd, probe, 0, probe.length, end);
    let from = 0;
    while (from >= 0 && from < n) {
      const i = probe.subarray(0, n).indexOf('hsqs', from);
      if (i < 0) break;
      if (i + 32 <= n) {
        const bs = probe.readUInt32LE(i + 12), major = probe.readUInt16LE(i + 28), minor = probe.readUInt16LE(i + 30);
        if (major === 4 && minor === 0 && bs >= 4096 && bs <= 1048576 && (bs & (bs - 1)) === 0) { offset = end + i; break; }
      }
      from = i + 4;
    }
  } finally {
    fs.closeSync(fd);
  }
  if (offset < 0) { await unpackAppImageType1(file, root, ctx); return; }
  const tmp = path.join(ctx.out, 'appimage.squashfs');
  fs.mkdirSync(ctx.out, { recursive: true });
  await new Promise((resolve, reject) => {
    fs.createReadStream(file, { start: offset }).on('error', reject).pipe(fs.createWriteStream(tmp)).on('finish', resolve).on('error', reject);
  });
  ctx.progress(0.3, 'Extraction de l’AppImage…');
  // on n'exécute JAMAIS l'AppImage (--appimage-extract lancerait du code inconnu)
  const us = which('unsquashfs');
  let r;
  if (us) r = await run(us, ['-f', '-n', '-d', root, tmp], { onLine: ctx.log, onChild: ctx.track, timeoutMs: 15 * 60 * 1000 });
  else if (sevenZip()) r = await run(sevenZip(), ['x', '-y', '-bd', '-o' + root, tmp], { onLine: ctx.log, onChild: ctx.track, timeoutMs: 15 * 60 * 1000 });
  else throw new Error('Il faut squashfs-tools ou p7zip pour ouvrir un AppImage : installez-les dans l’onglet Outils.');
  fs.rmSync(tmp, { force: true });
  if (!fs.existsSync(root) || !fs.readdirSync(root).length) throw new Error('Extraction de l’AppImage impossible (voir le journal).');
}


/** AppImage de type 1 : image ISO 9660 que 7-Zip sait ouvrir. */
async function unpackAppImageType1(file, root, ctx) {
  const z = sevenZip();
  if (!z) throw new Error('Système de fichiers de l’AppImage introuvable, et p7zip est absent : installez-le dans l’onglet Outils.');
  ctx.progress(0.3, 'Extraction de l’AppImage (7-Zip)…');
  await run(z, ['x', '-y', '-bd', '-o' + root, file], { onLine: ctx.log, onChild: ctx.track, timeoutMs: 15 * 60 * 1000 });
  if (!fs.existsSync(root) || !fs.readdirSync(root).length) throw new Error('Extraction de l’AppImage impossible (voir le journal).');
}

/** Programmes natifs (ELF) d'un dossier extrait : l'application n'est pas en JavaScript. */
function findNativeBinaries(root, max = 12) {
  const out = [];
  const walk = (d, depth) => {
    let list;
    try { list = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of list) {
      const full = path.join(d, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) { if (depth < 6 && e.name !== 'node_modules') walk(full, depth + 1); continue; }
      if (!e.isFile() || /\.so(\.|$)/.test(e.name)) continue;
      try {
        const fd = fs.openSync(full, 'r'); const b = Buffer.alloc(4); fs.readSync(fd, b, 0, 4, 0); fs.closeSync(fd);
        if (b.readUInt32BE(0) === 0x7f454c46) out.push({ path: full, size: fs.statSync(full).size });
      } catch {}
    }
  };
  walk(root, 0);
  return out.sort((a, b) => b.size - a.size).slice(0, max).map((x) => x.path);
}

/** Marqueurs de bundlers qui embarquent du JavaScript dans un exécutable. */
const BUNDLE_MARKERS = [
  ['pkg (Vercel)', Buffer.from('PAYLOAD_POSITION')],
  ['nexe', Buffer.from('<nexe~~sentinel>')],
  ['Bun', Buffer.from('---- Bun! ----')],
  ['Deno', Buffer.from('d3n0l4nd')],
  ['Node SEA', Buffer.from('NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1')],
];

async function findBundleMarker(file) {
  const keep = Math.max(...BUNDLE_MARKERS.map((m) => m[1].length)) - 1;
  let carry = Buffer.alloc(0), scanned = 0;
  for await (const chunk of fs.createReadStream(file, { highWaterMark: 8 * 1024 * 1024 })) {
    const buf = Buffer.concat([carry, chunk]);
    for (const [name, m] of BUNDLE_MARKERS) if (buf.includes(m)) return name;
    carry = buf.subarray(Math.max(0, buf.length - keep));
    scanned += chunk.length;
    if (scanned > 1.5 * 1024 * 1024 * 1024) break;
  }
  return '';
}

/** Décide, avant Ghidra, si un ELF/PE est en fait une application JS embarquée ou portable. */
async function sniff(j) {
  if (!['elf', 'pe'].includes(j.det?.kind)) return null;
  const z = sevenZip();
  if (j.det.kind === 'pe' && j.size > 5 * 1024 * 1024 && z) {
    const out = [];
    await run(z, ['l', '-slt', '-bd', j.path], { onLine: (l) => out.push(l), timeoutMs: 40000 });
    if (out.some((l) => /^Path = .*(app-(64|32|arm64)\.7z|\.asar$|resources[\\/]app[\\/])/i.test(l))) {
      return { engine: 'portable', format: 'Application Electron portable (.exe)', note: 'Exécutable portable Electron : l’application est extraite puis son JavaScript analysé.' };
    }
  }
  if (require('./extra-engines').findPyInstaller(j.path)) return { engine: 'pyinstaller', format: 'Application PyInstaller (Python)', note: 'Programme Python empaqueté avec PyInstaller : l’archive est extraite sans exécuter le programme, puis le code Python est décompilé ou désassemblé.' };
  const m = await findBundleMarker(j.path);
  if (m) return { engine: 'jsbundle', format: `Application JavaScript embarquée (${m})`, note: `Binaire ${m} : le JavaScript embarqué est extrait. Illisible si le bundler a compressé ou compilé le code en bytecode.` };
  return null;
}

/** Extrait les passages de JavaScript lisible d'un binaire. */
async function carveJs(file, onProgress) {
  const size = fs.statSync(file).size;
  const regions = [];
  let cur = [], curLen = 0, start = 0, inRun = false, pos = 0, total = 0;
  const jsLike = (t) => /(\bfunction\b|\brequire\(|module\.exports|=>|\bconst\b|\bvar\b|\bexports\.)/.test(t) && ((t.match(/[;{}()]/g) || []).length / t.length) > 0.02;
  const flush = () => {
    if (curLen >= 1500) {
      const text = Buffer.concat(cur).toString('utf8');
      if (jsLike(text) && regions.length < 600 && total < 120 * 1024 * 1024) { regions.push({ off: start, text }); total += text.length; }
    }
    cur = []; curLen = 0; inRun = false;
  };
  for await (const chunk of fs.createReadStream(file, { highWaterMark: 4 * 1024 * 1024 })) {
    let runStart = inRun ? 0 : -1;
    for (let k = 0; k < chunk.length; k++) {
      const b = chunk[k];
      const ok = (b >= 0x20 && b < 0x7f) || b === 9 || b === 10 || b === 13 || b >= 0x80;
      if (ok) {
        if (runStart < 0) { runStart = k; if (!inRun) { start = pos + k; inRun = true; } }
      } else if (runStart >= 0 || inRun) {
        if (runStart >= 0) { cur.push(chunk.subarray(runStart, k)); curLen += k - runStart; }
        flush();
        runStart = -1;
      }
    }
    if (runStart >= 0) { cur.push(chunk.subarray(runStart)); curLen += chunk.length - runStart; inRun = true; }
    pos += chunk.length;
    if (onProgress) onProgress(pos / size);
  }
  flush();
  return regions;
}

ENGINES.portable = async function portable(j, ctx) {
  const isDir = fs.statSync(j.path).isDirectory();
  let found;
  if (j.det.electron) {
    found = /\.asar$/i.test(j.det.electron) ? { asars: [j.det.electron], appDirs: [] } : { asars: [], appDirs: [j.det.electron] };
  } else {
    const root = path.join(ctx.dataDir, 'extract', j.id);
    fs.rmSync(root, { recursive: true, force: true });
    fs.mkdirSync(root, { recursive: true });
    if (j.det.appimage) await unpackAppImage(j.path, root, ctx);
    else await unpack7z(j.path, root, ctx);
    ctx.progress(0.7, 'Recherche de l’application JavaScript…');
    found = findApps(root);
  }
  let natives = [];
  if (!found.asars.length && !found.appDirs.length && j.det.appimage) natives = findNativeBinaries(path.join(ctx.dataDir, 'extract', j.id));
  if (!found.asars.length && !found.appDirs.length && !natives.length) throw new Error('Aucune application Electron / JavaScript ni programme natif trouvé dans ce paquet portable.');
  const children = [
    ...natives.map((a) => ({ path: a, name: `${path.relative(path.join(ctx.dataDir, 'extract', j.id), a)} › ${j.name}`, parent: j.id })),
    ...found.asars.map((a) => ({ path: a, name: `app.asar › ${j.name}`, parent: j.id })),
    ...found.appDirs.map((a) => ({ path: a, name: `resources/app › ${j.name}`, parent: j.id })),
  ];
  const text = [natives.length ? 'Programmes natifs détectés dans l’AppImage :' : 'Application Electron détectée :', ...children.map((c) => ' • ' + c.path), '', 'Chaque partie est ajoutée à la liste comme analyse séparée.'].join('\n');
  ctx.log(`${children.length} application(s) JavaScript trouvée(s).`);
  return { entries: [{ name: 'Contenu détecté', addr: '', size: text.length, sig: '', ext: false, thunk: false, ok: true, lang: 'txt', code: text }], skipped: 0, children, meta: { format: 'Application Electron portable', language: 'JavaScript', compiler: '', imageBase: '', pointerSize: 0 } };
};

ENGINES.jsbundle = async function jsbundle(j, ctx) {
  ctx.progress(0.05, 'Recherche du JavaScript dans le binaire…');
  const regions = await carveJs(j.path, (p) => ctx.progress(0.05 + p * 0.8, 'Lecture du binaire…'));
  if (!regions.length) throw new Error('Aucun JavaScript lisible : le bundle est compressé (pkg --compress) ou compilé en bytecode (bytenode, V8 snapshot).');
  const entries = [];
  let n = 0;
  for (const r of regions) {
    // grosses zones : on coupe aux sauts de ligne pour rester lisible
    const parts = [];
    if (r.text.length > 3 * 1024 * 1024 && r.text.includes('\n')) {
      let i = 0;
      while (i < r.text.length) {
        let e = Math.min(r.text.length, i + 2 * 1024 * 1024);
        const nl = r.text.indexOf('\n', e);
        e = nl > 0 && nl - e < 200000 ? nl : e;
        parts.push([i, r.text.slice(i, e)]);
        i = e;
      }
    } else parts.push([0, r.text]);
    for (const [o, t] of parts) {
      n++;
      const name = `fragment-${String(n).padStart(3, '0')}.js`;
      const code = `// décalage dans le binaire : 0x${(r.off + o).toString(16)}\n` + maybeBeautify(name, t);
      entries.push({ name, addr: '0x' + (r.off + o).toString(16), size: t.length, sig: name, ext: false, thunk: false, ok: true, lang: 'js', code });
    }
  }
  return { entries, skipped: 0, meta: { format: j.det.format, language: 'JavaScript', compiler: '', imageBase: '', pointerSize: 0 }, note: 'Fragments de JavaScript extraits des octets du binaire (les fichiers ne sont pas séparés).' };
};

function writeResult(out, meta, entries) {
  fs.mkdirSync(out, { recursive: true });
  fs.writeFileSync(path.join(out, 'meta.json'), JSON.stringify({ name: meta.name || '', functionCount: entries.length, symbolCount: 0, ...meta }));
  fs.writeFileSync(path.join(out, 'functions.json'), JSON.stringify(entries));
  const all = entries.map((e) => `/* ===== ${e.name} ===== */\n${e.code}\n`).join('\n');
  fs.writeFileSync(path.join(out, 'decompiled.c'), all);
}

module.exports = { sniff, findApps, init, findIlspy, download, ensureCfr, ensureJadx, ENGINES, writeResult, collectTextFiles, extractAsar, LANGS, langOf, extOf, hashComment, looksText, toolsStatus, which, run };
Object.assign(module.exports.ENGINES, (() => { const { pyinstaller, wasm, office, disasm, gguf } = require('./extra-engines'); return { pyinstaller, wasm, office, disasm, gguf }; })());
