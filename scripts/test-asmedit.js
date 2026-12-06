// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Édition de code lisible : désassemblage, ré-assemblage, remplissage NOP, refus si trop long. Ignoré sans python/capstone/keystone/gcc.
const fs = require('fs'), os = require('os'), path = require('path'), assert = require('assert'), cp = require('child_process');
const ok = (c) => cp.spawnSync('sh', ['-c', c]).status === 0;
if (!ok('command -v gcc') || !ok('python3 -c "import capstone,keystone"')) { console.log('test-asmedit ignoré (gcc/capstone/keystone absents)'); process.exit(0); }
const A = require('../src/asmedit'), BP = require('../src/binpatch');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gd-asm-'));
fs.writeFileSync(path.join(tmp, 't.c'), 'int add(int a,int b){return a+b;} int main(){return add(1,2);}');
const e = path.join(tmp, 't'); cp.execSync(`gcc -O0 ${path.join(tmp, 't.c')} -o ${e}`);
const va = parseInt(cp.execSync(`nm ${e}`).toString().match(/^([0-9a-f]+) T add$/m)[1], 16);
(async () => {
  const z = await A.load(tmp, e, 'x86-64', { addr: va, length: 200, stopRet: true });
  assert.ok(/ret/.test(z.text.split('\n').pop()), 'arrêt au premier ret');
  const a = await A.assemble(tmp, 'x86-64', 'mov eax, 42\nret', z.addr, z.size);
  BP.write(e, z.offset, a.hex);
  assert.equal(cp.spawnSync(e).status, 42);
  await assert.rejects(A.assemble(tmp, 'x86-64', 'nop\n'.repeat(z.size + 5), z.addr, z.size), /octets/);
  await assert.rejects(A.assemble(tmp, 'x86-64', 'bidon 1', z.addr, z.size), /Assembleur/);
  console.log('TEST ASMEDIT OK');
})().catch((x) => { console.error(x); process.exit(1); });
