// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Modification directe d'un fichier (exe, dll, ELF, gguf…) sans décompiler ni recompiler :
// lecture/écriture d'octets, remplacement par NOP, recherche, conversion adresse -> décalage, édition des métadonnées GGUF.
const fs = require('fs');
const path = require('path');
const G = require('./gguf');

const MAX_READ = 64 * 1024;

function head(fd, n) { const b = Buffer.alloc(n); const r = fs.readSync(fd, b, 0, n, 0); return b.subarray(0, r); }

/** Adresse virtuelle -> décalage dans le fichier (PE et ELF). Renvoie -1 si impossible. */
function vaToOffset(file, va) {
  const fd = fs.openSync(file, 'r');
  try {
    const h = head(fd, 4096);
    const rd = (off, n) => { const b = Buffer.alloc(n); fs.readSync(fd, b, 0, n, off); return b; };
    if (h.readUInt16LE(0) === 0x5a4d) { // PE
      const pe = h.readUInt32LE(0x3c); const nt = rd(pe, 24 + 240);
      if (nt.toString('latin1', 0, 4) !== 'PE\0\0') return -1;
      const nsec = nt.readUInt16LE(6), optSize = nt.readUInt16LE(20), magic = nt.readUInt16LE(24);
      const base = magic === 0x20b ? Number(nt.readBigUInt64LE(24 + 24)) : nt.readUInt32LE(24 + 28);
      const rva = va >= base ? va - base : va;
      const sec = rd(pe + 24 + optSize, nsec * 40);
      for (let i = 0; i < nsec; i++) {
        const o = i * 40, vs = sec.readUInt32LE(o + 8), vaS = sec.readUInt32LE(o + 12), raw = sec.readUInt32LE(o + 16), rs = sec.readUInt32LE(o + 20);
        if (rva >= vaS && rva < vaS + Math.max(vs, rs)) return rva - vaS < rs ? raw + (rva - vaS) : -1;
      }
      return rva < 0x400 ? rva : -1;
    }
    if (h.readUInt32BE(0) === 0x7f454c46) { // ELF
      const is64 = h[4] === 2, le = h[5] === 1; if (!le) return -1;
      const phoff = is64 ? Number(h.readBigUInt64LE(32)) : h.readUInt32LE(28);
      const phentsize = h.readUInt16LE(is64 ? 54 : 42), phnum = h.readUInt16LE(is64 ? 56 : 44);
      const ph = rd(phoff, phentsize * phnum);
      for (let i = 0; i < phnum; i++) {
        const o = i * phentsize; if (ph.readUInt32LE(o) !== 1) continue;
        const off = is64 ? Number(ph.readBigUInt64LE(o + 8)) : ph.readUInt32LE(o + 4);
        const v = is64 ? Number(ph.readBigUInt64LE(o + 16)) : ph.readUInt32LE(o + 8);
        const fsz = is64 ? Number(ph.readBigUInt64LE(o + 32)) : ph.readUInt32LE(o + 16);
        if (va >= v && va < v + fsz) return off + (va - v);
      }
      return -1;
    }
    return -1;
  } finally { fs.closeSync(fd); }
}

const parseHex = (s) => {
  const t = String(s || '').replace(/0x/gi, '').replace(/[\s,:-]/g, '');
  if (!t || t.length % 2 || /[^0-9a-f]/i.test(t)) throw new Error('Octets invalides : utilisez des paires hexadécimales (ex. 90 90 C3).');
  return Buffer.from(t, 'hex');
};

function backup(file) {
  const bak = file + '.orig';
  if (!fs.existsSync(bak)) fs.copyFileSync(file, bak);
  return bak;
}

function read(file, offset, length) {
  const size = fs.statSync(file).size;
  if (!(offset >= 0) || offset > size) throw new Error('Décalage hors du fichier (taille ' + size + ').');
  const n = Math.min(Math.max(1, length | 0), MAX_READ, size - offset);
  const fd = fs.openSync(file, 'r');
  try { const b = Buffer.alloc(n); fs.readSync(fd, b, 0, n, offset); return { offset, size, hex: b.toString('hex').replace(/../g, '$& ').trim(), ascii: b.toString('latin1').replace(/[^\x20-\x7e]/g, '.') }; }
  finally { fs.closeSync(fd); }
}

/** Écrit des octets à un décalage donné (la taille du fichier ne change jamais). */
function write(file, offset, bytes, { keepBackup = true } = {}) {
  const buf = Buffer.isBuffer(bytes) ? bytes : parseHex(bytes);
  const size = fs.statSync(file).size;
  if (!(offset >= 0) || offset + buf.length > size) throw new Error('L’écriture dépasse la fin du fichier : la taille ne peut pas changer ici.');
  const bak = keepBackup ? backup(file) : '';
  const fd = fs.openSync(file, 'r+');
  try { fs.writeSync(fd, buf, 0, buf.length, offset); } finally { fs.closeSync(fd); }
  return { written: buf.length, backup: bak };
}

/** Recherche de texte (UTF-8 ou UTF-16) ou d'octets. Renvoie jusqu'à 200 décalages. */
function search(file, query, mode) {
  const needles = mode === 'hex' ? [parseHex(query)] : [Buffer.from(String(query), 'utf8'), Buffer.from(String(query), 'utf16le')];
  if (needles.some((n) => !n.length)) throw new Error('Recherche vide.');
  const hits = []; const fd = fs.openSync(file, 'r'); const CH = 4 << 20; const buf = Buffer.alloc(CH + 256);
  try {
    let pos = 0; const size = fs.fstatSync(fd).size;
    while (pos < size && hits.length < 200) {
      const n = fs.readSync(fd, buf, 0, Math.min(buf.length, size - pos), pos);
      for (const nd of needles) {
        let i = 0;
        while ((i = buf.subarray(0, n).indexOf(nd, i)) >= 0 && hits.length < 200) { if (i < CH || n < buf.length) hits.push({ offset: pos + i, wide: nd.length !== Buffer.byteLength(String(query), 'utf8') && mode !== 'hex' }); i += 1; }
      }
      if (n < buf.length) break;
      pos += CH;
    }
  } finally { fs.closeSync(fd); }
  const seen = new Set();
  return hits.filter((h) => (seen.has(h.offset) ? false : seen.add(h.offset))).sort((a, b) => a.offset - b.offset);
}

/* ---------------- GGUF : modification des métadonnées ---------------- */
const NUM = { 0: ['readUInt8', 'writeUInt8', 1], 1: ['readInt8', 'writeInt8', 1], 2: ['readUInt16LE', 'writeUInt16LE', 2], 3: ['readInt16LE', 'writeInt16LE', 2], 4: ['readUInt32LE', 'writeUInt32LE', 4], 5: ['readInt32LE', 'writeInt32LE', 4], 6: ['readFloatLE', 'writeFloatLE', 4], 10: ['readBigUInt64LE', 'writeBigUInt64LE', 8], 11: ['readBigInt64LE', 'writeBigInt64LE', 8], 12: ['readDoubleLE', 'writeDoubleLE', 8] };

/** Clés modifiables (texte, nombres, booléens). Les listes (vocabulaire…) ne le sont pas. */
function ggufFields(file) {
  const g = G.readGguf(file, { maxArray: 1 });
  return Object.keys(g.spans).filter((k) => g.spans[k].type !== 9).map((k) => ({ key: k, type: g.spans[k].type === 8 ? 'string' : g.spans[k].type === 7 ? 'bool' : 'number', value: g.kv[k] }));
}

function encodeValue(g, t, v) {
  const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
  if (t === 8) { const s = Buffer.from(String(v), 'utf8'); if (g.big) return Buffer.concat([u64(s.length), s]); const l = Buffer.alloc(4); l.writeUInt32LE(s.length); return Buffer.concat([l, s]); }
  if (t === 7) return Buffer.from([/^(1|true|vrai|oui)$/i.test(String(v)) ? 1 : 0]);
  const n = NUM[t]; if (!n) throw new Error('Type non modifiable.');
  const b = Buffer.alloc(n[2]);
  if (n[0].includes('Big')) b[n[1]](BigInt(v)); else { const x = Number(v); if (Number.isNaN(x)) throw new Error('Nombre invalide : ' + v); b[n[1]](x); }
  return b;
}

/** Applique { clé: nouvelleValeur } au fichier GGUF. Les poids ne sont pas touchés. Renvoie { rewritten, backup }. */
function ggufEdit(file, changes) {
  const g = G.readGguf(file, { maxArray: 1 });
  const keys = Object.keys(changes || {});
  if (!keys.length) throw new Error('Aucune modification.');
  const fd = fs.openSync(file, 'r');
  const rd = (a, b) => { const buf = Buffer.alloc(b - a); fs.readSync(fd, buf, 0, buf.length, a); return buf; };
  let parts = [], cur = g.kvStart;
  try {
    const sorted = keys.map((k) => { const s = g.spans[k]; if (!s) throw new Error('Clé inconnue : ' + k); if (s.type === 9) throw new Error('Les listes ne sont pas modifiables : ' + k); return [k, s]; }).sort((a, b) => a[1].start - b[1].start);
    parts.push(rd(0, g.kvStart));
    for (const [k, s] of sorted) { parts.push(rd(cur, s.vstart)); parts.push(encodeValue(g, s.type, changes[k])); cur = s.end; }
    parts.push(rd(cur, g.infoEnd));
    let header = Buffer.concat(parts);
    const padded = Math.ceil(header.length / g.align) * g.align;
    header = Buffer.concat([header, Buffer.alloc(padded - header.length)]);
    if (padded === g.dataStart) { // même taille d'en-tête : écriture sur place, sans réécrire les poids
      const bak = file + '.orig-entete'; if (!fs.existsSync(bak) && !fs.existsSync(file + '.orig')) fs.writeFileSync(bak, rd(0, g.dataStart));
      const wfd = fs.openSync(file, 'r+'); try { fs.writeSync(wfd, header, 0, header.length, 0); } finally { fs.closeSync(wfd); }
      return { rewritten: false, backup: fs.existsSync(file + '.orig') ? file + '.orig' : bak };
    }
    const tmp = file + '.tmp'; const out = fs.openSync(tmp, 'w');
    try {
      fs.writeSync(out, header);
      const CH = 8 << 20; const b = Buffer.alloc(CH); let pos = g.dataStart;
      for (;;) { const n = fs.readSync(fd, b, 0, CH, pos); if (!n) break; fs.writeSync(out, b, 0, n); pos += n; }
    } finally { fs.closeSync(out); }
    const bak = file + '.orig';
    if (fs.existsSync(bak)) fs.rmSync(bak);
    fs.renameSync(file, bak); fs.renameSync(tmp, file);
    return { rewritten: true, backup: bak };
  } finally { fs.closeSync(fd); }
}

function restore(file) {
  const bak = file + '.orig', hb = file + '.orig-entete';
  if (fs.existsSync(bak)) { fs.copyFileSync(bak, file); return true; }
  if (fs.existsSync(hb)) { const b = fs.readFileSync(hb); const fd = fs.openSync(file, 'r+'); try { fs.writeSync(fd, b, 0, b.length, 0); } finally { fs.closeSync(fd); } return true; }
  throw new Error('Aucune sauvegarde (.orig) pour ce fichier.');
}

module.exports = { vaToOffset, read, write, search, ggufFields, ggufEdit, restore, parseHex };
