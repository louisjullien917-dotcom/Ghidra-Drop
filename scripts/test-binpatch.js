// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
const fs = require('fs'), os = require('os'), path = require('path'), assert = require('assert'), cp = require('child_process');
const B = require('../src/binpatch'), G = require('../src/gguf');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gd-bp-'));
// 1) GGUF : réécriture avec en-tête plus long, puis modification sur place, puis restauration
const mk = require('./gguf-fixture');
const f = path.join(tmp, 'm.gguf'); fs.writeFileSync(f, mk());
const before = fs.readFileSync(f);
let r = B.ggufEdit(f, { 'general.name': 'Un nom bien plus long que le précédent, pour décaler les poids', 'llama.context_length': 4096 });
let g = G.readGguf(f);
assert.ok(r.rewritten && g.kv['general.name'].startsWith('Un nom') && g.kv['llama.context_length'] === 4096 && !g.truncated);
assert.equal(fs.readFileSync(f).subarray(g.dataStart).toString('hex'), before.subarray(G.readGguf(f + '.orig').dataStart).toString('hex'), 'poids intacts');
r = B.ggufEdit(f, { 'llama.context_length': 8192 }); assert.ok(!r.rewritten); assert.equal(G.readGguf(f).kv['llama.context_length'], 8192);
B.restore(f); assert.equal(G.readGguf(f).kv['general.name'], 'Mini');
// 2) ELF : adresse -> décalage, lecture, NOP, recherche, restauration
if (cp.spawnSync('sh', ['-c', 'command -v gcc']).status === 0) {
  const c = path.join(tmp, 't.c'); fs.writeFileSync(c, 'int add(int a,int b){return a+b;} int main(){return add(1,2);}');
  const e = path.join(tmp, 't'); cp.execSync(`gcc -O0 ${c} -o ${e}`);
  const nm = cp.execSync(`nm ${e}`).toString().match(/^([0-9a-f]+) T add$/m);
  const off = B.vaToOffset(e, parseInt(nm[1], 16)); assert.ok(off > 0);
  const rd = B.read(e, off, 4); assert.ok(rd.hex.startsWith('f3 0f 1e fa') || rd.hex.startsWith('55 48'));
  const orig = fs.readFileSync(e);
  B.write(e, off, '90 90'); assert.equal(B.read(e, off, 2).hex, '90 90');
  assert.ok(B.search(e, 'GCC').length >= 1);
  B.restore(e); assert.ok(fs.readFileSync(e).equals(orig));
  assert.throws(() => B.write(e, orig.length - 1, '90 90'), /dépasse/);
}
console.log('TEST BINPATCH OK');
