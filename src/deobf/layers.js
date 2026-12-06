// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Désobfuscation STATIQUE pour les langages de script (Python, PHP, Ruby, Perl, Shell, PowerShell) :
// on retire les couches « blob encodé -> décodeurs -> exec/eval/sh » en les décodant nous-mêmes.
// Rien n'est jamais exécuté. Les décompressions sont plafonnées (anti « zip bomb »).
const zlib = require('zlib');

const MAX_OUT = 16 * 1024 * 1024;
const MAX_LAYERS = 12;

/* ---------- décodeurs élémentaires ---------- */
const clean64 = (s) => s.replace(/[\s\\]/g, '').replace(/-/g, '+').replace(/_/g, '/');
const dec = {
  b64: (b) => Buffer.from(clean64(b.toString('latin1')), 'base64'),
  hex: (b) => Buffer.from(b.toString('latin1').replace(/[^0-9a-fA-F]/g, ''), 'hex'),
  rev: (b) => Buffer.from(b).reverse(),
  rot13: (b) => Buffer.from(b.toString('latin1').replace(/[a-zA-Z]/g, (c) => { const base = c <= 'Z' ? 65 : 97; return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base); }), 'latin1'),
  zlib: (b) => {
    const o = { maxOutputLength: MAX_OUT };
    for (const f of [zlib.inflateSync, zlib.gunzipSync, zlib.inflateRawSync, zlib.unzipSync]) { try { return f(b, o); } catch {} }
    throw new Error('décompression impossible');
  },
  bz2: () => { throw new Error('bz2 non pris en charge'); },
};
// mot rencontré dans l'appel -> décodeur
const TOKENS = [
  [/^(b64decode|base64_decode|decode_base64|decode64|urlsafe_b64decode|standard_b64decode|FromBase64String|atob|b64)$/i, 'b64'],
  [/^(unhexlify|fromhex|hex2bin|a2b_hex|b16decode)$/i, 'hex'],
  [/^(decompress|uncompress|inflate|gzinflate|gzuncompress|gzdecode|zlib_decode|Inflate|GzipStream|DeflateStream|unzip)$/i, 'zlib'],
  [/^(str_rot13|rot13|rot_13)$/i, 'rot13'],
  [/^(strrev|reverse)$/i, 'rev'],
];
const toDecoder = (w) => { for (const [re, k] of TOKENS) if (re.test(w)) return k; return null; };

const printable = (b) => {
  if (!b || !b.length) return 0;
  let ok = 0;
  const n = Math.min(b.length, 4000);
  for (let i = 0; i < n; i++) { const c = b[i]; if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || c >= 194) ok++; }
  return ok / n;
};
const asText = (b) => b.toString('utf8');

/* ---------- lecture d'un appel entre parenthèses (en respectant les chaînes) ---------- */
function balanced(src, open) {
  let depth = 0; let q = null;
  for (let i = open; i < src.length; i++) {
    const c = src[i];
    if (q) { if (c === '\\') i++; else if (c === q) q = null; continue; }
    if (c === '"' || c === "'") { q = c; continue; }
    if (c === '(') depth++;
    else if (c === ')') { depth--; if (depth === 0) return i; }
  }
  return -1;
}
/** Sépare littéraux de chaîne et mots-clés (hors chaînes) d'une expression. */
function scan(expr) {
  const lits = []; const words = [];
  let i = 0;
  while (i < expr.length) {
    const c = expr[i];
    if (c === '"' || c === "'") {
      let j = i + 1; let s = '';
      while (j < expr.length && expr[j] !== c) { if (expr[j] === '\\' && j + 1 < expr.length) { s += expr[j + 1] === 'n' ? '' : expr[j + 1]; j += 2; } else s += expr[j++]; }
      lits.push(s); i = j + 1;
    } else if (/[A-Za-z_]/.test(c)) {
      let j = i; while (j < expr.length && /[\w$]/.test(expr[j])) j++;
      words.push(expr.slice(i, j)); i = j;
    } else i++;
  }
  return { lits, words };
}

/** Applique les décodeurs (du plus intérieur au plus extérieur) ; null si rien d'exploitable. */
function decodeChain(lits, words, { utf16 = false } = {}) {
  const blob = lits.filter((s) => s.length >= 24).join('');
  if (blob.length < 24) return null;
  const chain = words.map(toDecoder).filter(Boolean);
  if (!chain.length) return null;
  let cur = Buffer.from(blob, 'latin1');
  const used = [];
  for (const k of chain.reverse()) {
    try { cur = dec[k](cur); used.push(k); } catch { return null; }
    if (cur.length > MAX_OUT) return null;
  }
  const text = utf16 ? cur.toString('utf16le') : asText(cur);
  if (!utf16 && printable(cur) < 0.85) return { binary: true, used, bytes: cur };
  return { text, used };
}

/* ---------- langages à appel eval/exec( … ) ---------- */
const SINKS = {
  py: /\b(?:exec|eval)\s*\(/g,
  php: /\b(?:eval|assert)\s*\(/g,
  rb: /\beval\s*\(/g,
  pl: /\beval\s*\(/g,
};
const LANG_OF = { py: 'py', php: 'php', rb: 'rb', pl: 'pl', pm: 'pl' };

function unwrapCall(code, kind) {
  const re = new RegExp(SINKS[kind].source, 'g');
  let m;
  while ((m = re.exec(code))) {
    const open = m.index + m[0].length - 1;
    const close = balanced(code, open);
    if (close < 0) continue;
    const args = code.slice(open + 1, close);
    if (args.length < 40) continue;
    const { lits, words } = scan(args);
    const r = decodeChain(lits, words);
    if (!r) continue;
    if (r.binary) return { note: `couche décodée (${r.used.join('+')}) mais binaire (bytecode marshal / chiffré) : non lisible statiquement` };
    let end = close + 1;
    if (code[end] === ';') end++;
    let text = r.text;
    if (kind === 'php') text = text.replace(/^\s*<\?php\s*/i, '');
    const label = `/* couche décodée : ${r.used.join(' → ')} */`;
    const cm = kind === 'py' || kind === 'rb' || kind === 'pl' ? label.replace('/* ', '# ').replace(' */', '') : label;
    return { code: code.slice(0, m.index) + cm + '\n' + text.replace(/\s+$/, '') + '\n' + code.slice(end), tech: `${kind === 'py' ? 'Python' : kind === 'php' ? 'PHP' : kind === 'rb' ? 'Ruby' : 'Perl'} : ${r.used.join('+')} puis exec/eval` };
  }
  return null;
}

/* ---------- Shell ---------- */
function unwrapShell(code) {
  const lines = code.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    if (ln.length < 60) continue;
    if (!/(base64\s+(-d|-D|--decode)|xxd\s+-r|gunzip|zcat|openssl\s+enc)/.test(ln)) continue;
    const m = /(['"]?)([A-Za-z0-9+/=]{48,}|(?:[0-9a-fA-F]{2}){32,})\1/.exec(ln);
    if (!m) continue;
    const ops = [];
    for (const t of ln.slice(m.index + m[0].length).matchAll(/base64\s+(?:-d|-D|--decode)|xxd\s+-r\s+-p|gunzip|zcat|gzip\s+-d|zlib-flate\s+-uncompress|\brev\b|tr\s+['"]A-Za-z['"]\s+['"]N-ZA-Mn-za-m['"]/g)) {
      const s = t[0];
      ops.push(/^base64/.test(s) ? 'b64' : /^xxd/.test(s) ? 'hex' : /rev/.test(s) ? 'rev' : /^tr/.test(s) ? 'rot13' : 'zlib');
    }
    if (!ops.length) continue;
    let cur = Buffer.from(m[2], 'latin1');
    try { for (const k of ops) cur = dec[k](cur); } catch { continue; }
    if (printable(cur) < 0.85) return { note: 'script shell : couche décodée mais binaire (ELF ? chiffré ?)' };
    lines.splice(i, 1, `# couche décodée : ${ops.join(' → ')}`, asText(cur).replace(/\s+$/, ''));
    return { code: lines.join('\n'), tech: `Shell : ${ops.join('+')} puis exécution` };
  }
  return null;
}

/* ---------- PowerShell ---------- */
function unwrapPowerShell(code) {
  const lines = code.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const ln = lines[i];
    let m = /-(?:e|ec|en|enc|encodedcommand)\s+['"]?([A-Za-z0-9+/=]{40,})/i.exec(ln);
    if (m) {
      const buf = Buffer.from(m[1], 'base64');
      const t = buf.toString('utf16le');
      if (printable(Buffer.from(t, 'utf8')) > 0.9) {
        lines.splice(i, 1, '# -EncodedCommand décodé', t.replace(/\s+$/, ''));
        return { code: lines.join('\n'), tech: 'PowerShell : -EncodedCommand (UTF-16 base64)' };
      }
    }
    m = /FromBase64String\(\s*['"]([A-Za-z0-9+/=]{40,})['"]\s*\)/i.exec(ln);
    if (m && /(iex|invoke-expression|\|\s*iex)/i.test(code)) {
      let cur = Buffer.from(m[1], 'base64');
      const tail = ln.slice(m.index);
      try {
        if (/GzipStream|DeflateStream/i.test(ln + (lines[i + 1] || ''))) cur = dec.zlib(cur);
      } catch { continue; }
      const t = /Unicode/i.test(tail) ? cur.toString('utf16le') : cur.toString('utf8');
      if (printable(Buffer.from(t, 'utf8')) > 0.9) {
        lines.splice(i, 1, '# FromBase64String décodé', t.replace(/\s+$/, ''));
        return { code: lines.join('\n'), tech: 'PowerShell : base64 puis Invoke-Expression' };
      }
    }
  }
  return null;
}

/* ---------- Marqueurs d'obfuscateurs commerciaux (détection seule, non réversibles) ---------- */
function markers(code, kind) {
  const n = [];
  if (kind === 'py' && /(__pyarmor__|pyarmor_runtime|from pyarmor_runtime)/.test(code)) n.push('PyArmor : chiffrement propriétaire, non réversible statiquement');
  if (kind === 'php' && /(ionCube|sg_load\(|Zend\s*Guard|@?Zend Optimizer|\$__[A-Za-z]+\s*=\s*"ZEND)/i.test(code)) n.push('PHP : ionCube / Zend Guard (bytecode chiffré), non réversible');
  if (kind === 'py' && /\bexec\s*\(\s*(?:lzma|bz2)\.decompress/.test(code)) n.push('Python : couche lzma/bz2 (à décoder avec python3 -c … lzma.decompress, jamais exec)');
  if (kind === 'sh' && /(shc\b|SHC|Generated by shc)/.test(code)) n.push('Shell : possible shc (script compilé)');
  return n;
}

const KIND = { ...LANG_OF, sh: 'sh', bash: 'sh', zsh: 'sh', ps1: 'ps' };

/** Déroule toutes les couches d'un texte. Renvoie { code, techniques, notes } ou null si rien. */
function unwrap(code, ext) {
  const kind = KIND[ext];
  if (!kind) return null;
  const notes = markers(code, kind);
  const techniques = [];
  let cur = code;
  for (let n = 0; n < MAX_LAYERS; n++) {
    const r = kind === 'sh' ? unwrapShell(cur) : kind === 'ps' ? unwrapPowerShell(cur) : unwrapCall(cur, kind);
    if (!r) break;
    if (r.note) { notes.push(r.note); break; }
    cur = r.code; techniques.push(r.tech);
    notes.push(...markers(cur, kind));
  }
  if (!techniques.length && !notes.length) return null;
  return { code: cur, changed: techniques.length > 0, techniques, notes: [...new Set(notes)] };
}

/** Applique unwrap() aux entrées non-JS. Modifie en place (entry.obf / orig / code). */
function unwrapEntries(entries, { log = () => {} } = {}) {
  const sum = { detected: 0, changed: 0, techniques: [], notes: 0 };
  for (const e of entries) {
    if (!e.code || e.code.length > 8 * 1024 * 1024 || e.obf) continue;
    let r;
    try { r = unwrap(e.code, e.lang); } catch { r = null; }
    if (!r) continue;
    sum.detected++;
    const techs = [...r.techniques, ...r.notes];
    e.obf = { techniques: techs, steps: r.techniques, changed: r.changed, notes: r.notes };
    sum.techniques.push(...techs);
    if (r.changed) {
      e.orig = e.code; e.code = r.code; e.size = r.code.length; sum.changed++;
      log(`${e.name} : ${r.techniques.length} couche(s) retirée(s) (${r.techniques.join(' ; ')})`);
    }
    for (const n of r.notes) { sum.notes++; log(`${e.name} : ${n}`); }
  }
  sum.techniques = [...new Set(sum.techniques)];
  return sum;
}

module.exports = { unwrap, unwrapEntries };
