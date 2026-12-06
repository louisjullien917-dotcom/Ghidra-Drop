// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Moteurs supplémentaires : wasm, office (olevba factice), désassemblage de secours, PyInstaller (échantillon optionnel : argument).
const fs = require('fs'); const os = require('os'); const path = require('path'); const assert = require('assert');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gd-extra-'));
// faux olevba
const bin = path.join(tmp, 'bin'); fs.mkdirSync(bin);
fs.writeFileSync(path.join(bin, 'olevba'), '#!/bin/sh\necho "VBA MACRO Module1.bas"\necho "Shell(\\"powershell -enc AAAA\\")"\necho "http://evil.exemple/payload.exe"\n', { mode: 0o755 });
process.env.PATH = bin + path.delimiter + process.env.PATH;
const { Jobs } = require('../src/jobs');
(async () => {
  const wabt = await require('wabt')();
  const m = wabt.parseWat('t.wat', '(module (func $add (export "add") (param i32 i32) (result i32) local.get 0 local.get 1 i32.add) (func $mul (param i32) (result i32) local.get 0 i32.const 2 i32.mul))');
  fs.writeFileSync(path.join(tmp, 'demo.wasm'), Buffer.from(m.toBinary({}).buffer));
  // « document » OLE factice
  fs.writeFileSync(path.join(tmp, 'facture.doc'), Buffer.concat([Buffer.from('d0cf11e0a1b11ae1', 'hex'), Buffer.alloc(600, 1)]));
  const items = [path.join(tmp, 'demo.wasm'), path.join(tmp, 'facture.doc')];
  const elf = fs.existsSync('/bin/true') ? '/bin/true' : null;
  if (elf) { fs.copyFileSync(elf, path.join(tmp, 'prog')); items.push(path.join(tmp, 'prog')); }
  if (process.argv[2] && fs.existsSync(process.argv[2])) items.push(process.argv[2]);
  const jobs = new Jobs({ dataDir: path.join(tmp, 'data'), cfg: () => ({ ghidraDir: '', concurrency: 2, timeoutMin: 1, funcTimeout: 10 }), emit: () => {} });
  await jobs.add(items);
  const t0 = Date.now();
  while ([...jobs.jobs.values()].some((j) => ['queued', 'analyzing'].includes(j.status))) { if (Date.now() - t0 > 120000) throw new Error('timeout'); await new Promise((r) => setTimeout(r, 100)); }
  const all = [...jobs.jobs.values()];
  for (const j of all) console.log(`${j.name}[${j.det.engine}]=${j.status}${j.stats ? '(' + j.stats.total + ')' : ''}${j.error ? ' ' + j.error : ''}`);
  const by = (n) => all.find((j) => j.name === n);
  assert.equal(by('demo.wasm').status, 'done');
  assert.ok(jobs.functions(by('demo.wasm').id).some((f) => f.name === '$add' && f.code.includes('i32.add')));
  assert.equal(by('facture.doc').status, 'done'); assert.equal(by('facture.doc').det.engine, 'office');
  if (elf && !require('../src/ghidra').findGhidra(path.join(tmp, 'data'), '')) {
    assert.equal(by('prog').det.engine, 'disasm'); assert.equal(by('prog').status, 'done');
    assert.ok(jobs.functions(by('prog').id).length > 3);
  }
  const pyi = all.find((j) => j.det.engine === 'pyinstaller');
  if (process.argv[2]) { assert.ok(pyi && pyi.status === 'done', 'PyInstaller attendu'); assert.ok(jobs.functions(pyi.id).some((f) => /demoapp|app/.test(f.name) && f.code.length > 50)); }
  console.log('TOUS LES TESTS MOTEURS SUPPLEMENTAIRES PASSENT');
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
