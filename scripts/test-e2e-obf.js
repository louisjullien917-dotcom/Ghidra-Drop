// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Dépose un fichier JS obfusqué (argument : chemin) dans Jobs et vérifie détection + désobfuscation.
const fs = require('fs'); const os = require('os'); const path = require('path'); const assert = require('assert');
const { Jobs } = require('../src/jobs');
const src = process.argv[2] || path.join(__dirname, '..', 'tests', 'fixtures', 'obf', 'o1.js');
if (!src || !fs.existsSync(src)) { console.log('échantillon absent : test ignoré'); process.exit(0); }
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gd-e2e-'));
const jobs = new Jobs({ dataDir: path.join(tmp, 'data'), cfg: () => ({ ghidraDir: '', concurrency: 1, timeoutMin: 1, funcTimeout: 10, deobfuscate: true }), emit: () => {} });
(async () => {
  await jobs.add([src]);
  const t0 = Date.now();
  while ([...jobs.jobs.values()].some((j) => ['queued', 'analyzing'].includes(j.status))) { if (Date.now() - t0 > 90000) throw new Error('timeout'); await new Promise((r) => setTimeout(r, 100)); }
  const j = [...jobs.jobs.values()][0];
  console.log(j.status, JSON.stringify(j.stats));
  assert.equal(j.status, 'done');
  assert.equal(j.stats.obfuscated, 1); assert.equal(j.stats.deobfuscated, 1);
  const l = jobs.functionList(j.id)[0];
  assert.ok(l.hasOrig && l.obf.changed && !('orig' in l));
  assert.ok(jobs.code(j.id, 0).length > 0);
  assert.ok(jobs.original(j.id, 0).length > 0);
  console.log('E2E DESOBFUSCATION OK');
  process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
