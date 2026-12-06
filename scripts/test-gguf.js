// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Construit un minuscule fichier GGUF v3 et vérifie la lecture (métadonnées, modèle de discussion, tenseurs, troncature).
const fs = require('fs'), os = require('os'), path = require('path'), assert = require('assert');
const G = require('../src/gguf');
const parts = [];
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
const str = (s) => Buffer.concat([u64(Buffer.byteLength(s)), Buffer.from(s)]);
const kvS = (k, v) => Buffer.concat([str(k), u32(8), str(v)]);
const kvU = (k, v) => Buffer.concat([str(k), u32(4), u32(v)]);
const toks = ['<s>', '</s>', 'bonjour', '<|im_start|>'];
const kvArr = Buffer.concat([str('tokenizer.ggml.tokens'), u32(9), u32(8), u64(toks.length), ...toks.map(str)]);
const head = Buffer.concat([Buffer.from('GGUF'), u32(3), u64(2), u64(6),
  kvS('general.architecture', 'llama'), kvS('general.name', 'Mini'), kvU('llama.context_length', 2048), kvU('llama.block_count', 2),
  kvS('tokenizer.chat_template', '{{ messages }} http://exemple.test'), kvArr,
  str('blk.0.attn_q.weight'), u32(2), u64(64), u64(64), u32(0), u64(0),
  str('output.weight'), u32(2), u64(64), u64(4), u32(2), u64(16384)]);
const pad = Buffer.alloc((32 - (head.length % 32)) % 32);
const data = Buffer.alloc(16384 + (256 / 32) * 18);
const full = Buffer.concat([head, pad, data]);
const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'gd-gguf-')), 'mini.gguf');
fs.writeFileSync(f, full);
const g = G.readGguf(f), d = G.describe(g);
assert.equal(g.kv['general.name'], 'Mini'); assert.equal(g.tensors.length, 2); assert.equal(g.truncated, false);
assert.ok(d.entries.some((e) => e.name.startsWith('Modèle de discussion')) && d.warns.some((w) => /adresse web/.test(w)));
assert.ok(d.entries.find((e) => e.name === 'Vocabulaire').code.includes('"bonjour"'));
fs.writeFileSync(f + '.cut', full.subarray(0, full.length - 8000));
assert.equal(G.readGguf(f + '.cut').truncated, true);
fs.writeFileSync(f + '.bad', Buffer.from('GGUF\x03\x00\x00\x00'));
assert.throws(() => G.readGguf(f + '.bad'), /tronqué/);
// bout en bout via l'application
const { Jobs } = require('../src/jobs');
(async () => {
  const jobs = new Jobs({ dataDir: path.join(path.dirname(f), 'data'), cfg: () => ({ ghidraDir: '', concurrency: 1, timeoutMin: 1, funcTimeout: 10 }), emit: () => {} });
  await jobs.add([f]); const t0 = Date.now();
  while ([...jobs.jobs.values()].some((j) => ['queued', 'analyzing'].includes(j.status))) { if (Date.now() - t0 > 20000) throw new Error('timeout'); await new Promise((r) => setTimeout(r, 100)); }
  const j = [...jobs.jobs.values()][0];
  assert.equal(j.det.engine, 'gguf'); assert.equal(j.status, 'done', j.error);
  assert.ok(jobs.functions(j.id).some((x) => x.name === 'Résumé du modèle' && x.code.includes('llama')));
  console.log('TEST GGUF OK'); process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
