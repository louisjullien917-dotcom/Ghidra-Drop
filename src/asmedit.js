// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Édition du code d'un programme sous forme lisible (assembleur), sans décompiler ni recompiler tout le programme :
// la zone choisie est désassemblée (capstone), modifiée en texte, ré-assemblée (keystone) puis écrite à la même place.
const fs = require('fs');
const path = require('path');
const { spawn } = require('child_process');
const E = require('./engines');
const RT = require('./runtime');
const BP = require('./binpatch');

const libDirs = (dataDir) => [RT.root() && path.join(RT.root(), 'tools', 'asmlib'), path.join(dataDir, 'tools', 'asmlib')].filter(Boolean);
const py = () => RT.pythonBin() || E.which('python3') || E.which('python');
// fs standard : le script est dans l'asar, Python ne peut pas le lire lui-même, on lui passe le texte
const SCRIPT = () => require('fs').readFileSync(path.join(__dirname, 'engines', 'asm.py'), 'utf8');

function call(dataDir, payload) {
  const p = py();
  if (!p) return Promise.reject(new Error('python3 est introuvable (il est inclus dans les versions complètes, sinon installez-le).'));
  const libs = libDirs(dataDir).filter((d) => fs.existsSync(d));
  const env = { ...process.env, PYTHONPATH: libs.concat(process.env.PYTHONPATH || []).join(path.delimiter) };
  return new Promise((resolve, reject) => {
    const cp = spawn(p, ['-c', SCRIPT()], { env });
    let o = '', e = '';
    cp.stdout.on('data', (d) => (o += d)); cp.stderr.on('data', (d) => (e += d));
    cp.on('error', reject);
    cp.on('close', () => {
      try {
        const r = JSON.parse(o.trim().split('\n').pop());
        if (r.error) reject(new Error(r.error)); else resolve(r);
      } catch { reject(new Error(/No module named/.test(e) ? 'NOLIB' : 'Désassembleur indisponible : ' + (e.trim().split('\n').pop() || 'aucune réponse'))); }
    });
    cp.stdin.end(JSON.stringify(payload));
  });
}

/** Installe capstone + keystone (pip) dans le dossier de données si besoin. */
async function ensureLibs(dataDir, log) {
  try { await call(dataDir, { op: 'asm', arch: 'x86-64', text: 'nop', addr: 0 }); return; } catch (e) { if (e.message !== 'NOLIB') throw e; }
  const p = py(); if (!p) throw new Error('python3 est introuvable.');
  log && log('Installation de capstone et keystone (pip)…');
  const r = await E.run(p, ['-m', 'pip', 'install', '--disable-pip-version-check', '--target', path.join(dataDir, 'tools', 'asmlib'), 'capstone', 'keystone-engine'], { onLine: log, timeoutMs: 10 * 60 * 1000 });
  if (r.code !== 0) throw new Error('Impossible d’installer capstone/keystone avec pip (Internet requis).');
}

/** Désassemble la zone [addr, addr+length) d'un fichier et renvoie des lignes lisibles. */
async function load(dataDir, file, arch, { addr, offset, length, stopRet }) {
  await ensureLibs(dataDir);
  let off = offset;
  let va = addr;
  if (off == null) { off = BP.vaToOffset(file, addr); if (off < 0) throw new Error('Adresse non convertible en décalage de fichier : saisissez un décalage.'); }
  if (va == null) va = off;
  const r = BP.read(file, off, Math.min(Math.max(4, length | 0), 4096));
  const hex = r.hex.replace(/ /g, '');
  const d = await call(dataDir, { op: 'disasm', arch, hex, addr: va, length: Math.min(length | 0, hex.length / 2), stop_ret: !!stopRet });
  if (!d.lines.length) throw new Error('Aucune instruction valide à cet endroit (données ?).');
  return { offset: off, addr: va, size: d.used, nop: d.nop, text: d.lines.map((l) => l.text).join('\n'), lines: d.lines };
}

/** Assemble le texte modifié ; renvoie les octets (complétés par des NOP) s'ils tiennent dans la zone d'origine. */
async function assemble(dataDir, arch, text, addr, size) {
  const clean = String(text || '').split('\n').map((l) => l.replace(/;.*$/, '').trim()).filter(Boolean).join('\n');
  if (!clean) throw new Error('Aucune instruction.');
  const a = await call(dataDir, { op: 'asm', arch, text: clean.replace(/\n/g, '; '), addr });
  const n = a.hex.length / 2;
  if (n > size) throw new Error(`Le nouveau code fait ${n} octets, mais la zone d’origine n’en a que ${size}. Raccourcissez-le (ou ajoutez de la place en choisissant plus d’octets).`);
  const nopB = a.nop.length / 2;
  if ((size - n) % nopB) throw new Error('Impossible de compléter exactement avec des NOP : ajustez le code.');
  return { hex: a.hex + a.nop.repeat((size - n) / nopB), used: n, size, padded: size - n };
}

module.exports = { load, assemble, ensureLibs };
