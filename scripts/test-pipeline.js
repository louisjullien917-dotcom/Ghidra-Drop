// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Test sans Electron ni vrai Ghidra : un faux « analyzeHeadless » imite la sortie de Ghidra.
// Vérifie la détection de format, la file d'attente multi-fichiers et la lecture des résultats.
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { Jobs } = require('../src/jobs');
const { detect } = require('../src/detect');

const tmp = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'gd-test-'));
const gh = path.join(tmp, 'ghidra_99.0_PUBLIC');
fs.mkdirSync(path.join(gh, 'support'), { recursive: true });
fs.mkdirSync(path.join(gh, 'Ghidra'), { recursive: true });
fs.writeFileSync(path.join(gh, 'Ghidra', 'application.properties'), 'application.version=99.0\n');
fs.writeFileSync(path.join(gh, 'support', 'analyzeHeadless'), `#!/bin/bash
# faux Ghidra : args = proj name -import FILE -scriptPath DIR -postScript X.java OUT TIMEOUT ...
while [ $# -gt 0 ]; do case "$1" in -import) F="$2"; shift;; -postScript) OUT="$3"; shift 3;; esac; shift; done
echo "INFO  Opening project"
echo "INFO  IMPORTING: file://$F"
echo "INFO  Import succeeded"
echo "INFO  ANALYZING all memory and code"
sleep 1
echo "INFO  ExportDecompiled.java> @@TOTAL 3"
echo "INFO  ExportDecompiled.java> @@PROGRESS 3 3"
if grep -q BADFILE "$F" 2>/dev/null; then echo "ERROR Import failed: No load spec found"; exit 0; fi
mkdir -p "$OUT"
echo '{"name":"x","format":"ELF","language":"x86:LE:64:default","compiler":"gcc","imageBase":"00100000","pointerSize":8,"functionCount":3,"symbolCount":9}' > "$OUT/meta.json"
cat > "$OUT/functions.json" <<'J'
[
{"name":"main","addr":"00101000","size":42,"sig":"int main(void)","ext":false,"thunk":false,"ok":true,"code":"\\nint main(void)\\n{\\n  puts(\\"salut\\");\\n  return 0;\\n}\\n\\n"},
{"name":"FUN_00101100","addr":"00101100","size":10,"sig":"void FUN_00101100(void)","ext":false,"thunk":false,"ok":true,"code":"void FUN_00101100(void)\\n{\\n  return;\\n}\\n"},
{"name":"puts","addr":"EXTERNAL:0001","size":1,"sig":"int puts(char *s)","ext":true,"thunk":false,"ok":false,"code":"/* Fonction externe */\\n"}
]
J
echo "// decompiled" > "$OUT/decompiled.c"
echo "INFO  ExportDecompiled.java> @@DONE 2 0 3"
exit 0
`, { mode: 0o755 });

// --- faux fichiers ---
const elf = '/bin/ls';
const pe = path.join(tmp, 'prog.exe');
const buf = Buffer.alloc(512);
buf.write('MZ');
buf.writeUInt32LE(0x80, 0x3c);
buf.write('PE\0\0', 0x80, 'latin1');
buf.writeUInt16LE(0x8664, 0x84);
buf.writeUInt16LE(0x020b, 0x98);
fs.writeFileSync(pe, buf);
const txt = path.join(tmp, 'notes.txt');
fs.writeFileSync(txt, 'juste du texte\n');
const bad = path.join(tmp, 'bad.bin');
// en-tête ELF valide + marqueur : le faux Ghidra simule un échec d'import
fs.writeFileSync(bad, Buffer.concat([fs.readFileSync('/bin/ls').subarray(0, 64), Buffer.from('BADFILE')]));

// --- détection ---
const dElf = detect(elf), dPe = detect(pe), dTxt = detect(txt);
console.log('ELF :', dElf.format, dElf.arch, dElf.bits);
console.log('PE  :', dPe.format, dPe.arch, dPe.bits);
assert.strictEqual(dElf.kind, 'elf');
assert.strictEqual(dPe.kind, 'pe');
assert.strictEqual(dPe.arch, 'x86-64');
assert.strictEqual(dPe.bits, 64);
assert.strictEqual(dTxt.supported, true); // le texte est affiché par le moteur « source »
assert.strictEqual(dTxt.engine, 'source');

// --- file d'attente ---
const events = [];
let maxParallel = 0;
const jobs = new Jobs({ dataDir: path.join(tmp, 'data'), cfg: () => ({ ghidraDir: gh, javaHome: '', concurrency: 2, timeoutMin: 1, funcTimeout: 10 }), emit: (ev, p) => {
  events.push([ev, p]);
  if (ev === 'job') maxParallel = Math.max(maxParallel, [...jobs.jobs.values()].filter((j) => j.status === 'analyzing').length);
} });
fs.mkdirSync(path.join(tmp, 'data', 'scripts'), { recursive: true });

(async () => {
  const blob = path.join(tmp, 'blob.dat');
  fs.writeFileSync(blob, Buffer.from([0, 1, 2, 3, 0, 0, 255, 254, 0, 0]));
  const created = await jobs.add([elf, pe, blob, bad, '/bin/cat', txt]);
  assert.strictEqual(created.length, 6);
  assert.strictEqual(jobs.jobs.get(created[2].id).status, 'unsupported');
  const t0 = Date.now();
  while ([...jobs.jobs.values()].some((j) => ['queued', 'analyzing'].includes(j.status))) {
    if (Date.now() - t0 > 30000) throw new Error('timeout du test');
    await new Promise((r) => setTimeout(r, 100));
  }
  const by = Object.fromEntries([...jobs.jobs.values()].map((j) => [j.name, j]));
  console.log('statuts :', Object.entries(by).map(([n, j]) => `${n}=${j.status}`).join(' '));
  assert.strictEqual(by.ls.status, 'done');
  assert.strictEqual(by['prog.exe'].status, 'done');
  assert.strictEqual(by.cat.status, 'done');
  assert.strictEqual(by['bad.bin'].status, 'error');
  assert.strictEqual(by['blob.dat'].status, 'unsupported');
  assert.strictEqual(by['notes.txt'].status, 'done');
  assert.ok(maxParallel === 2, 'doit analyser 2 logiciels en parallèle (obtenu ' + maxParallel + ')');
  assert.strictEqual(by.ls.stats.total, 3);
  assert.strictEqual(by.ls.stats.decompiled, 2);
  assert.strictEqual(by.ls.stats.external, 1);
  const list = jobs.functionList(by.ls.id);
  assert.ok(!('code' in list[0]));
  assert.ok(jobs.code(by.ls.id, 0).includes('puts("salut")'));
  assert.deepStrictEqual(jobs.grep(by.ls.id, 'salut'), [0]);
  assert.ok(jobs.readLog(by.ls.id).includes('@@PROGRESS'));
  assert.ok(by['bad.bin'].error.includes('No load spec'));
  // retry + remove
  jobs.remove(by.cat.id);
  assert.ok(!fs.existsSync(jobs.outDir(by.cat.id)));
  console.log('Parallélisme max observé :', maxParallel);
  console.log('TOUS LES TESTS PASSENT');
  fs.rmSync(tmp, { recursive: true, force: true });
})().catch((e) => { console.error('ÉCHEC :', e); process.exit(1); });
