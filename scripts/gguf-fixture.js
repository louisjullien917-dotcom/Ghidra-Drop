// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Fabrique un minuscule fichier GGUF v3 pour les tests.
module.exports = function mk() {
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
  return full;
};
