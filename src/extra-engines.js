// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Moteurs supplémentaires : PyInstaller, WebAssembly (WAT), macros Office (olevba), désassemblage de secours (objdump).
const fs = require('./fsx');
const path = require('path');
const E = require('./engines');
const { run, which } = E;

const meta = (format, language, compiler = '') => ({ format, language, compiler, imageBase: '', pointerSize: 0 });
const entry = (name, addr, code, lang = 'asm') => ({ name, addr, size: code.length, sig: addr, ext: false, thunk: false, ok: true, lang, code });

/* ---------- PyInstaller ---------- */
function findPyInstaller(file) {
  try {
    const size = fs.statSync(file).size;
    const n = Math.min(size, 512 * 1024);
    const fd = fs.openSync(file, 'r');
    const buf = Buffer.alloc(n);
    fs.readSync(fd, buf, 0, n, size - n);
    fs.closeSync(fd);
    return buf.includes(Buffer.from('MEI\x0c\x0b\x0a\x0b\x0e', 'latin1'));
  } catch { return false; }
}

async function pyinstaller(j, ctx) {
  const py = which('python3') || which('python');
  if (!py) throw new Error('python3 est introuvable (il est inclus dans les versions complètes, sinon installez-le).');
  const script = require('fs').readFileSync(path.join(__dirname, 'engines', 'pyi_extract.py'), 'utf8'); // fs standard : le script est dans l’asar
  const dir = path.join(ctx.out, 'pyinstaller');
  ctx.progress(0.2, 'Extraction de l’archive PyInstaller…');
  const lines = [];
  const r = await run(py, ['-I', '-c', script, j.path, dir], { onLine: (l) => lines.push(l), onChild: ctx.track, timeoutMs: 10 * 60 * 1000 });
  let info = null;
  for (let i = lines.length - 1; i >= 0 && !info; i--) { try { info = JSON.parse(lines[i]); } catch {} }
  if (r.code !== 0 || !info || !info.ok) throw new Error('Extraction PyInstaller impossible : ' + ((info && info.notes || []).join(' ') || lines.slice(-2).join(' ')));
  const dec = which('pycdc') || which('decompyle3') || which('uncompyle6');
  const entries = [];
  const listing = info.files.map((f) => `${f.type}\t${f.size}\t${f.name}`).join('\n');
  entries.push(entry('contenu-archive.txt', 'liste', `Python ${info.target_python} (magic ${info.magic})\n\n${listing}\n`, 'txt'));
  let n = 0;
  for (const u of info.user) {
    ctx.progress(0.4 + 0.5 * (++n / Math.max(1, info.user.length)), `Module ${u.module}`);
    const pyc = path.join(dir, u.pyc);
    let done = false;
    if (dec) {
      const out = [];
      const base = path.basename(dec);
      const args = base === 'pycdc' ? [pyc] : [pyc];
      const rr = await run(dec, args, { onLine: (l) => out.push(l), onChild: ctx.track, timeoutMs: 120000 });
      if (rr.code === 0 && out.length && !out.some((l) => /Unsupported|Traceback|error/i.test(l))) { entries.push(entry(u.module + '.py', 'source', out.join('\n'), 'py')); done = true; }
    }
    if (u.dis) entries.push(entry(u.module + '.dis', done ? 'bytecode' : 'bytecode (dis)', u.dis));
    else if (!done) entries.push(entry(u.module + '.pyc', 'non lisible', `# Bytecode Python ${info.target_python} extrait dans pyinstaller/${u.pyc}\n# Le python3 utilisé (${info.running_python}) ne peut pas le désassembler.\n# Installez pycdc ou decompyle3, ou relancez avec Python ${info.target_python}.\n`, 'py'));
  }
  const note = `PyInstaller (Python ${info.target_python}) : ${info.files.length} fichiers extraits sans exécuter le programme dans « pyinstaller/ », ${info.user.length} module(s) utilisateur.` + (dec ? '' : ' Pas de décompilateur Python (pycdc / decompyle3) : désassemblage seulement.');
  return { entries, skipped: 0, meta: meta('PyInstaller (Python ' + info.target_python + ')', 'Python', dec ? path.basename(dec) : 'dis'), note };
}

/* ---------- WebAssembly ---------- */
async function wasm(j, ctx) {
  ctx.progress(0.2, 'Lecture du module WebAssembly…');
  const wabt = await require('wabt')();
  const mod = wabt.readWasm(new Uint8Array(fs.readFileSync(j.path)), { readDebugNames: true });
  try { mod.generateNames(); mod.applyNames(); } catch {}
  const text = mod.toText({ foldExprs: false, inlineExport: false });
  mod.destroy();
  const lines = text.split('\n');
  const entries = [];
  let head = []; let cur = null;
  const flush = () => { if (cur) { const code = cur.lines.join('\n'); entries.push(entry(cur.name, 'func', code)); cur = null; } };
  for (const l of lines) {
    const m = /^ {2}\(func (\$[^\s)]+)/.exec(l);
    if (m) { flush(); cur = { name: m[1], lines: [l] }; continue; }
    if (cur) { if (/^ {2}\(/.test(l) || /^\)/.test(l)) flush(); else { cur.lines.push(l); continue; } }
    head.push(l);
  }
  flush();
  entries.unshift(entry('module (globales, imports, exports)', 'module', head.join('\n')));
  return { entries, skipped: 0, meta: meta('WebAssembly (WAT)', 'WebAssembly', 'wabt'), note: `${entries.length - 1} fonction(s) en format texte WAT. Pour du pseudo-C, ajoutez l’extension Ghidra WebAssembly (onglet Outils).` };
}

/* ---------- Macros Office ---------- */
function olevbaCmd(dataDir) {
  const exe = which('olevba');
  if (exe) return { cmd: exe, args: [], env: process.env };
  const py = which('python3') || which('python');
  const RT = require('./runtime');
  const libs = [RT.root() && path.join(RT.root(), 'tools', 'pylib'), path.join(dataDir, 'tools', 'pylib')].filter(Boolean);
  const lib = libs.find((l) => fs.existsSync(path.join(l, 'oletools')));
  if (py && lib) return { cmd: py, args: ['-m', 'oletools.olevba'], env: { ...process.env, PYTHONPATH: lib } };
  return null;
}
async function office(j, ctx) {
  const o = olevbaCmd(ctx.dataDir);
  if (!o) throw new Error('olevba est introuvable : installez « oletools » dans l’onglet Outils.');
  ctx.progress(0.2, 'Extraction des macros (olevba)…');
  const lines = [];
  const r = await run(o.cmd, [...o.args, '--decode', '--deobf', j.path], { env: o.env, onLine: (l) => lines.push(l), onChild: ctx.track, timeoutMs: 5 * 60 * 1000 });
  if (!lines.length) throw new Error('olevba n’a rien renvoyé' + (r.error ? ' : ' + r.error : '.'));
  const text = lines.join('\n');
  const none = /No VBA or XLM Macros found/i.test(text);
  return { entries: [entry('macros.vba', none ? 'aucune macro' : 'macros', text, 'vb')], skipped: 0, meta: meta('Document Office', 'VBA / XLM', 'oletools'), note: none ? 'Aucune macro détectée dans ce document.' : 'Macros extraites et décodées (olevba) ; indicateurs suspects listés dans le panneau Indicateurs.' };
}

/* ---------- Désassemblage de secours (sans Ghidra) ---------- */
async function disasm(j, ctx) {
  const obj = which('objdump');
  if (!obj) throw new Error('objdump est introuvable (paquet binutils) : installez Ghidra ou binutils.');
  ctx.progress(0.1, 'Désassemblage (objdump)…');
  const fns = []; let cur = null; let total = 0; let truncated = false;
  const LIMIT = 4_000_000;
  const r = await run(obj, ['-d', '-M', 'intel', '--no-show-raw-insn', '-C', j.path], {
    onChild: ctx.track, timeoutMs: 15 * 60 * 1000,
    onLine: (l) => {
      if (total > LIMIT) { truncated = true; return; }
      const m = /^([0-9a-f]+) <(.+)>:$/.exec(l);
      if (m) { cur = { addr: m[1], name: m[2], lines: [] }; fns.push(cur); return; }
      if (cur) { cur.lines.push(l); total++; }
    },
  });
  if (!fns.length) throw new Error('objdump n’a produit aucune fonction (format non pris en charge ?).');
  const hdr = []; await run(obj, ['-f', '-h', j.path], { onLine: (l) => hdr.push(l), timeoutMs: 60000 });
  const str = []; const sbin = which('strings');
  if (sbin) await run(sbin, ['-a', '-n', '8', j.path], { onLine: (l) => { if (str.length < 5000) str.push(l); }, timeoutMs: 120000 });
  const entries = [entry('en-tête et sections', 'objdump', hdr.join('\n'), 'txt')];
  for (const f of fns.slice(0, 30000)) {
    const code = `; ${f.name} @ 0x${f.addr}\n` + f.lines.filter((x) => x.trim()).join('\n');
    entries.push({ name: f.name, addr: '0x' + f.addr, size: code.length, sig: f.name, ext: false, thunk: false, ok: true, lang: 'asm', code });
  }
  if (str.length) entries.push(entry('chaînes de caractères', 'strings', str.join('\n'), 'txt'));
  return { entries, skipped: 0, meta: meta('Désassemblage (objdump)', 'Assembleur', 'objdump'), note: 'Ghidra est absent : désassemblage seulement (pas de code C).' + (truncated ? ' Sortie tronquée (très gros programme).' : '') };
}

/* ---------- Modèle GGUF ---------- */
async function gguf(j, ctx) {
  ctx.progress(0.1, 'Lecture de l’en-tête GGUF…');
  const G = require('./gguf');
  const g = G.readGguf(j.path);
  ctx.progress(0.6, 'Mise en forme…');
  const d = G.describe(g);
  const entries = d.entries.map((e) => entry(e.name, e.sig, e.code, e.lang));
  return { entries, skipped: 0, meta: meta('Modèle GGUF v' + g.version, 'Modèle d’IA (' + d.arch + ')', d.dominant), note: d.warns.join(' ') || 'Modèle lu sans charger les poids.' };
}

module.exports = { gguf, pyinstaller, wasm, office, disasm, findPyInstaller, olevbaCmd };
