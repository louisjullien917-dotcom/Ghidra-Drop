// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Lecture d'un fichier modèle .gguf (llama.cpp) : en-tête, métadonnées, modèle de discussion, vocabulaire, tenseurs.
// Rien n'est chargé en mémoire au-delà de l'en-tête : les poids ne sont jamais lus.
const fs = require('fs');

const GGML = { 0: ['F32', 1, 4], 1: ['F16', 1, 2], 2: ['Q4_0', 32, 18], 3: ['Q4_1', 32, 20], 6: ['Q5_0', 32, 22], 7: ['Q5_1', 32, 24], 8: ['Q8_0', 32, 34], 9: ['Q8_1', 32, 36], 10: ['Q2_K', 256, 84], 11: ['Q3_K', 256, 110], 12: ['Q4_K', 256, 144], 13: ['Q5_K', 256, 176], 14: ['Q6_K', 256, 210], 15: ['Q8_K', 256, 292], 16: ['IQ2_XXS', 256, 66], 17: ['IQ2_XS', 256, 74], 18: ['IQ3_XXS', 256, 98], 19: ['IQ1_S', 256, 50], 20: ['IQ4_NL', 32, 18], 21: ['IQ3_S', 256, 110], 22: ['IQ2_S', 256, 82], 23: ['IQ4_XS', 256, 136], 24: ['I8', 1, 1], 25: ['I16', 1, 2], 26: ['I32', 1, 4], 27: ['I64', 1, 8], 28: ['F64', 1, 8], 29: ['IQ1_M', 256, 56], 30: ['BF16', 1, 2] };
const FTYPE = { 0: 'F32', 1: 'F16', 2: 'Q4_0', 3: 'Q4_1', 7: 'Q8_0', 8: 'Q5_0', 9: 'Q5_1', 10: 'Q2_K', 11: 'Q3_K_S', 12: 'Q3_K_M', 13: 'Q3_K_L', 14: 'Q4_K_S', 15: 'Q4_K_M', 16: 'Q5_K_S', 17: 'Q5_K_M', 18: 'Q6_K', 32: 'BF16' };

class Reader {
  constructor(fd, size) { this.fd = fd; this.size = size; this.buf = Buffer.alloc(1 << 20); this.start = 0; this.len = 0; this.pos = 0; }
  need(n) {
    if (this.pos + n > this.size) throw new Error('Fichier tronqué ou en-tête corrompu.');
    if (this.pos >= this.start && this.pos + n <= this.start + this.len) return;
    if (n > this.buf.length) this.buf = Buffer.alloc(n);
    this.len = fs.readSync(this.fd, this.buf, 0, this.buf.length, this.pos); this.start = this.pos;
    if (this.len < n) throw new Error('Fichier tronqué ou en-tête corrompu.');
  }
  take(n) { this.need(n); const o = this.pos - this.start; this.pos += n; return this.buf.subarray(o, o + n); }
  u8() { return this.take(1)[0]; } i8() { return this.take(1).readInt8(0); }
  u16() { return this.take(2).readUInt16LE(0); } i16() { return this.take(2).readInt16LE(0); }
  u32() { return this.take(4).readUInt32LE(0); } i32() { return this.take(4).readInt32LE(0); }
  f32() { return this.take(4).readFloatLE(0); } f64() { return this.take(8).readDoubleLE(0); }
  u64() { return Number(this.take(8).readBigUInt64LE(0)); } i64() { return Number(this.take(8).readBigInt64LE(0)); }
}

function readGguf(file, { maxArray = 400000 } = {}) {
  const fd = fs.openSync(file, 'r');
  try {
    const size = fs.fstatSync(fd).size;
    const r = new Reader(fd, size);
    if (r.take(4).toString('latin1') !== 'GGUF') throw new Error('Ce fichier n’est pas un modèle GGUF (signature absente).');
    const version = r.u32();
    if (version < 1 || version > 3) throw new Error(`Version GGUF ${version} non prise en charge.`);
    const big = version >= 2;
    const cnt = () => (big ? r.u64() : r.u32());
    const tensorCount = cnt(), kvCount = cnt();
    if (tensorCount > 5e6 || kvCount > 1e6) throw new Error('En-tête GGUF incohérent (nombres démesurés).');
    const str = () => { const n = cnt(); if (n > 256 * 1024 * 1024) throw new Error('Chaîne démesurée : fichier corrompu.'); return r.take(n).toString('utf8'); };
    const val = (t) => {
      switch (t) {
        case 0: return r.u8(); case 1: return r.i8(); case 2: return r.u16(); case 3: return r.i16();
        case 4: return r.u32(); case 5: return r.i32(); case 6: return r.f32(); case 7: return !!r.u8();
        case 8: return str(); case 10: return r.u64(); case 11: return r.i64(); case 12: return r.f64();
        case 9: {
          const et = r.u32(); const n = cnt(); const keep = Math.min(n, maxArray); const a = [];
          for (let i = 0; i < n; i++) { const v = val(et); if (i < keep) a.push(v); }
          a.total = n; return a;
        }
        default: throw new Error('Type de métadonnée inconnu : ' + t);
      }
    };
    const kv = {}; const order = []; const spans = {}; const kvStart = r.pos;
    for (let i = 0; i < kvCount; i++) { const s = r.pos; const k = str(); const t = r.u32(); const vs = r.pos; kv[k] = val(t); order.push(k); spans[k] = { start: s, vstart: vs, end: r.pos, type: t }; }
    const kvEnd = r.pos;
    const tensors = [];
    for (let i = 0; i < tensorCount; i++) {
      const name = str(); const nd = r.u32(); if (nd > 8) throw new Error('Tenseur invalide : ' + name);
      const dims = []; for (let d = 0; d < nd; d++) dims.push(big ? r.u64() : r.u32());
      const type = r.u32(); const offset = r.u64();
      const g = GGML[type]; const n = dims.reduce((a, b) => a * b, 1);
      const bytes = g ? Math.ceil(n / g[1]) * g[2] : null;
      tensors.push({ name, dims, type, typeName: g ? g[0] : 'type ' + type, offset, n, bytes });
    }
    const infoEnd = r.pos;
    const align = Number(kv['general.alignment']) || 32;
    const dataStart = Math.ceil(r.pos / align) * align;
    const expected = tensors.reduce((a, t) => a + (t.bytes || 0), 0);
    return { version, big, size, kv, order, spans, kvStart, kvEnd, infoEnd, align, tensors, dataStart, expected, truncated: size < dataStart + expected - align * tensors.length };
  } finally { fs.closeSync(fd); }
}

const human = (n) => (n >= 1e9 ? (n / 1e9).toFixed(2) + ' Md' : n >= 1e6 ? (n / 1e6).toFixed(1) + ' M' : String(n));
const mo = (b) => (b >= 1073741824 ? (b / 1073741824).toFixed(2) + ' Go' : (b / 1048576).toFixed(1) + ' Mo');

/** Transforme le fichier en « entrées » lisibles (une par rubrique). */
function describe(g) {
  const kv = g.kv; const arch = kv['general.architecture'] || '?';
  const a = (k) => kv[`${arch}.${k}`];
  const params = g.tensors.reduce((s, t) => s + t.n, 0);
  const byType = {};
  for (const t of g.tensors) { const b = (byType[t.typeName] ||= { n: 0, bytes: 0, params: 0 }); b.n++; b.bytes += t.bytes || 0; b.params += t.n; }
  const dominant = Object.entries(byType).sort((x, y) => y[1].params - x[1].params)[0]?.[0] || '?';
  const lines = [
    `Modèle        : ${kv['general.name'] || '(sans nom)'}`,
    `Architecture  : ${arch}`,
    `Paramètres    : ${human(params)} (${params.toLocaleString('fr-FR')})`,
    `Quantification: ${dominant}${kv['general.file_type'] !== undefined ? ` (file_type ${kv['general.file_type']}${FTYPE[kv['general.file_type']] ? ' = ' + FTYPE[kv['general.file_type']] : ''})` : ''}`,
    `Taille fichier: ${mo(g.size)} · poids ≈ ${mo(g.expected)} · ${g.tensors.length} tenseurs · GGUF v${g.version}`,
    `Contexte      : ${a('context_length') ?? '?'} jetons`,
    `Couches       : ${a('block_count') ?? '?'}   Embedding : ${a('embedding_length') ?? '?'}   Têtes : ${a('attention.head_count') ?? '?'} (KV : ${a('attention.head_count_kv') ?? '?'})`,
    `Vocabulaire   : ${kv['tokenizer.ggml.tokens']?.total ?? a('vocab_size') ?? '?'} jetons · tokenizer ${kv['tokenizer.ggml.model'] || '?'}`,
  ];
  for (const k of ['general.author', 'general.organization', 'general.license', 'general.url', 'general.repo_url', 'general.source.url', 'general.description', 'general.quantized_by', 'general.basename', 'general.finetune', 'general.version'])
    if (kv[k] !== undefined) lines.push(`${k.replace('general.', '').padEnd(14)}: ${String(kv[k]).slice(0, 300)}`);
  const warns = [];
  if (g.truncated) warns.push('⚠ Le fichier est plus petit que ce que décrivent ses tenseurs : téléchargement incomplet ou fichier coupé.');
  if (!kv['tokenizer.chat_template']) warns.push('ℹ Pas de modèle de discussion intégré : le format d’invite devra être donné à la main.');
  const tpl = String(kv['tokenizer.chat_template'] || '');
  if (/https?:\/\//i.test(tpl)) warns.push('⚠ Le modèle de discussion contient une adresse web : à vérifier.');
  if (/(ignore|disregard).{0,30}(previous|above|instructions)/i.test(tpl)) warns.push('⚠ Le modèle de discussion contient une consigne inhabituelle (« ignore les instructions… ») : à relire.');
  const summary = lines.join('\n') + (warns.length ? '\n\n' + warns.join('\n') : '');

  const meta = g.order.map((k) => {
    const v = kv[k];
    if (Array.isArray(v)) return `${k} = [${v.slice(0, 12).map((x) => JSON.stringify(x)).join(', ')}${v.total > 12 ? `, … ${v.total} éléments` : ''}]`;
    return `${k} = ${typeof v === 'string' ? JSON.stringify(v.length > 2000 ? v.slice(0, 2000) + '…' : v) : v}`;
  }).join('\n');

  const quant = ['type            tenseurs   paramètres        taille'].concat(Object.entries(byType).sort((x, y) => y[1].bytes - x[1].bytes).map(([k, b]) => `${k.padEnd(14)} ${String(b.n).padStart(9)} ${human(b.params).padStart(12)} ${mo(b.bytes).padStart(12)}`)).join('\n');
  const tensors = g.tensors.map((t) => `${t.name.padEnd(46)} ${t.typeName.padEnd(8)} [${t.dims.join(' × ')}]  ${t.bytes ? mo(t.bytes) : '?'}  @0x${(g.dataStart + t.offset).toString(16)}`).join('\n');
  const out = [
    { name: 'Résumé du modèle', sig: arch, code: summary, lang: 'txt' },
    { name: 'Métadonnées', sig: `${g.order.length} clés`, code: meta, lang: 'txt' },
  ];
  if (tpl) out.push({ name: 'Modèle de discussion (chat template)', sig: 'jinja', code: tpl, lang: 'txt' });
  if (kv['general.description']) out.push({ name: 'Description', sig: '', code: String(kv['general.description']), lang: 'txt' });
  out.push({ name: 'Quantification', sig: dominant, code: quant, lang: 'txt' });
  out.push({ name: 'Tenseurs', sig: `${g.tensors.length}`, code: tensors, lang: 'txt' });
  const toks = kv['tokenizer.ggml.tokens'];
  if (Array.isArray(toks)) {
    const types = kv['tokenizer.ggml.token_type'] || [];
    const special = [];
    toks.forEach((t, i) => { if (types[i] === 3 || types[i] === 4 || /^<\|.*\|>$|^<[^>]{2,24}>$/.test(t)) special.push(`${i}\t${JSON.stringify(t)}`); });
    for (const k of ['bos', 'eos', 'unknown', 'padding', 'eot', 'eom']) { const id = kv[`tokenizer.ggml.${k}_token_id`]; if (id !== undefined) special.unshift(`${k.toUpperCase()} = ${id} ${JSON.stringify(toks[id] ?? '?')}`); }
    out.push({ name: 'Jetons spéciaux', sig: `${special.length}`, code: special.slice(0, 5000).join('\n'), lang: 'txt' });
    out.push({ name: 'Vocabulaire', sig: `${toks.total}`, code: toks.slice(0, 50000).map((t, i) => `${i}\t${JSON.stringify(t)}`).join('\n') + (toks.total > 50000 ? `\n… ${toks.total - 50000} autres jetons` : ''), lang: 'txt' });
  }
  return { entries: out, params, arch, dominant, warns };
}

module.exports = { readGguf, describe, GGML };
