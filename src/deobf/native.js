// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Programmes natifs : repère les packers (UPX, ASPack, Themida, VMProtect…) et dépaquette UPX si `upx` est installé.
// Les packers commerciaux ne sont que signalés : ils ne se dépaquettent pas de façon fiable et automatique.
const fs = require('../fsx');
const path = require('path');
const { execFile } = require('child_process');

const SIGS = [
  ['UPX', /UPX[0!]|UPX!\x0d|\$Info: This file is packed with the UPX/],
  ['ASPack', /ASPack|\.aspack|\.adata/],
  ['Themida / WinLicense', /Themida|WinLicense|\.themida/],
  ['VMProtect', /\.vmp0|\.vmp1|VMProtect/],
  ['MPRESS', /MPRESS1|MPRESS2|\.MPRESS/],
  ['PECompact', /PECompact|PEC2/],
  ['Enigma Protector', /Enigma protector|\.enigma1/],
];

function entropy(buf) {
  if (!buf.length) return 0;
  const c = new Array(256).fill(0);
  for (let i = 0; i < buf.length; i++) c[buf[i]]++;
  let h = 0;
  for (const n of c) if (n) { const p = n / buf.length; h -= p * Math.log2(p); }
  return h;
}

/** Lit au plus 8 Mo répartis sur le fichier. */
function inspect(file) {
  const st = fs.statSync(file);
  const fd = fs.openSync(file, 'r');
  try {
    const parts = [];
    const take = (pos, len) => { const b = Buffer.alloc(Math.min(len, Math.max(0, st.size - pos))); fs.readSync(fd, b, 0, b.length, pos); parts.push(b); };
    if (st.size <= 8 << 20) take(0, st.size);
    else { take(0, 2 << 20); take(Math.floor(st.size / 2), 2 << 20); take(st.size - (2 << 20), 2 << 20); }
    const buf = Buffer.concat(parts);
    const text = buf.toString('latin1');
    const packers = SIGS.filter(([, re]) => re.test(text)).map(([n]) => n);
    return { packers, upx: packers.includes('UPX'), entropy: Number(entropy(buf).toFixed(2)), size: st.size };
  } finally { fs.closeSync(fd); }
}

const which = (n) => { for (const d of (process.env.PATH || '').split(path.delimiter)) { const p = path.join(d, n); try { fs.accessSync(p, fs.constants.X_OK); return p; } catch {} } return ''; };

/** Copie le fichier puis lance `upx -d` sur la copie (l'original n'est jamais modifié). */
function unpackUpx(file, outDir) {
  return new Promise((resolve) => {
    const upx = which('upx');
    if (!upx) return resolve({ ok: false, reason: 'upx absent (installez-le dans l’onglet Outils)' });
    fs.mkdirSync(outDir, { recursive: true });
    const dst = path.join(outDir, 'unpacked-' + path.basename(file));
    fs.copyFileSync(file, dst);
    execFile(upx, ['-d', '-qq', dst], { timeout: 120000 }, (err) => {
      if (err) { try { fs.rmSync(dst, { force: true }); } catch {} resolve({ ok: false, reason: 'upx -d a échoué (fichier modifié ou protégé ?)' }); } else resolve({ ok: true, path: dst });
    });
  });
}

module.exports = { inspect, unpackUpx };
