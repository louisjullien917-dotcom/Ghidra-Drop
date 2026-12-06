// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Test des moteurs non-Ghidra : asar (Electron), dossier source, .pyc, archive zip.
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { execFileSync } = require('child_process');
const { Jobs } = require('../src/jobs');

const tmp = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'gd-eng-'));
const asarSrc = process.argv[2] || path.join(__dirname, '..', 'dist', 'linux-unpacked', 'resources', 'app.asar');

// projet C++ + JS minifié
const proj = path.join(tmp, 'projet');
fs.mkdirSync(path.join(proj, 'src'), { recursive: true });
fs.mkdirSync(path.join(proj, 'node_modules', 'x'), { recursive: true });
fs.writeFileSync(path.join(proj, 'src', 'main.cpp'), '#include <iostream>\nint main(){ std::cout << "salut"; return 0; }\n');
fs.writeFileSync(path.join(proj, 'src', 'app.min.js'), 'function a(){' + 'var x=1;'.repeat(400) + '}a();');
fs.writeFileSync(path.join(proj, 'node_modules', 'x', 'i.js'), 'ignored');
fs.writeFileSync(path.join(proj, 'blob.bin'), Buffer.from([0, 1, 2, 3, 0, 0, 255]));
// pyc
fs.writeFileSync(path.join(tmp, 'm.py'), 'def f(a):\n    return a + 1\nprint(f(2))\n');
execFileSync('python3', ['-m', 'py_compile', path.join(tmp, 'm.py')]);
const pyc = fs.readdirSync(path.join(tmp, '__pycache__')).map((f) => path.join(tmp, '__pycache__', f))[0];
// zip contenant du code
execFileSync('zip', ['-qr', path.join(tmp, 'projet.zip'), 'projet', '-x', 'projet/node_modules/*'], { cwd: tmp });

const jobs = new Jobs({ dataDir: path.join(tmp, 'data'), cfg: () => ({ ghidraDir: '', concurrency: 3, timeoutMin: 1, funcTimeout: 10 }), emit: () => {} });
(async () => {
  const items = [proj, pyc, path.join(tmp, 'projet.zip'), asarSrc, path.join(proj, 'src', 'main.cpp')];
  await jobs.add(items);
  const t0 = Date.now();
  while ([...jobs.jobs.values()].some((j) => ['queued', 'analyzing'].includes(j.status))) {
    if (Date.now() - t0 > 60000) throw new Error('timeout');
    await new Promise((r) => setTimeout(r, 100));
  }
  const all = [...jobs.jobs.values()];
  console.log(all.map((j) => `${j.name}[${j.det.engine}]=${j.status}${j.stats ? '(' + j.stats.total + ')' : ''}${j.error ? ' ' + j.error : ''}`).join('\n'));
  const by = (n) => all.find((j) => j.name === n);
  const d = by('projet');
  assert.strictEqual(d.status, 'done');
  const names = jobs.functionList(d.id).map((f) => f.name).sort();
  assert.deepStrictEqual(names, ['src/app.min.js', 'src/main.cpp']);
  const js = jobs.code(d.id, names.indexOf('src/app.min.js') === 0 ? jobs.functionList(d.id).findIndex((f) => f.name === 'src/app.min.js') : 0);
  assert.ok(js.split('\n').length > 50, 'JS minifié doit être remis en forme');
  const p = all.find((j) => j.det.engine === 'pyc');
  assert.strictEqual(p.status, 'done');
  assert.ok(jobs.code(p.id, 0).includes('BINARY_OP') || jobs.code(p.id, 0).includes('BINARY_ADD'));
  const z = by('projet.zip');
  assert.strictEqual(z.status, 'done');
  assert.ok(jobs.functionList(z.id).some((f) => f.name.endsWith('main.cpp')));
  const a = all.find((j) => j.det.engine === 'asar');
  assert.strictEqual(a.status, 'done');
  assert.ok(jobs.functionList(a.id).some((f) => f.name === 'package.json'));
  assert.ok(jobs.functionList(a.id).some((f) => f.name.endsWith('main.js')));
  assert.strictEqual(by('main.cpp').status, 'done');
  // ---- apps JS portables ----
  const unpacked = path.join(__dirname, '..', 'dist', 'linux-unpacked');
  if (fs.existsSync(path.join(unpacked, 'resources', 'app.asar'))) {
    // 1) l'exécutable Electron : seul le JS est analysé (pas Chromium)
    const exe = path.join(unpacked, 'ghidra-drop');
    const dexe = require('../src/detect').detect(exe);
    assert.strictEqual(dexe.engine, 'portable');
    // 2) le dossier portable complet
    // 3) un binaire « pkg » factice : ELF + marqueur + JS en clair
    const fake = path.join(tmp, 'monapp-pkg');
    const js = 'const fs = require("fs");\nfunction hello(name) { console.log("salut " + name); return name.length; }\nmodule.exports = { hello };\n'.repeat(40);
    fs.writeFileSync(fake, Buffer.concat([fs.readFileSync('/bin/ls').subarray(0, 4096), Buffer.from('PAYLOAD_POSITION PAYLOAD_SIZE'), Buffer.alloc(64), Buffer.from(js), Buffer.alloc(64, 0)]));
    const before = jobs.jobs.size;
    await jobs.add([exe, unpacked, fake]);
    const t1 = Date.now();
    while ([...jobs.jobs.values()].some((j) => ['queued', 'analyzing'].includes(j.status))) {
      if (Date.now() - t1 > 60000) throw new Error('timeout portable');
      await new Promise((r) => setTimeout(r, 100));
    }
    const list = [...jobs.jobs.values()].slice(before);
    console.log(list.map((j) => `${j.name}[${j.det.engine}]=${j.status}${j.stats ? '(' + j.stats.total + ')' : ''}${j.error ? ' ' + j.error : ''}`).join('\n'));
    const exeJob = list.find((j) => j.name === 'ghidra-drop' && j.det.kind === 'elf');
    assert.strictEqual(exeJob.status, 'done');
    assert.ok(list.some((j) => j.det.engine === 'asar' && j.status === 'done' && j.parent), 'l’app.asar doit être analysé comme enfant');
    const fk = list.find((j) => j.name === 'monapp-pkg');
    assert.strictEqual(fk.det.engine, 'jsbundle');
    assert.strictEqual(fk.status, 'done');
    assert.ok(jobs.code(fk.id, 0).includes('function hello'));
  }
  console.log('TOUS LES TESTS MOTEURS PASSENT');
  fs.rmSync(tmp, { recursive: true, force: true });
})().catch((e) => { console.error('ÉCHEC', e); process.exit(1); });
