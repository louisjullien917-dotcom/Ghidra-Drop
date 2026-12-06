// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// AppImage natif (squashfs) : extraction sans exécution, puis analyse du programme ELF contenu. Ignoré sans mksquashfs/gcc.
const fs = require('fs'), os = require('os'), path = require('path'), assert = require('assert'), cp = require('child_process');
const has = (c) => cp.spawnSync('sh', ['-c', `command -v ${c}`]).status === 0;
if (!has('mksquashfs') || !has('gcc') || !has('unsquashfs')) { console.log('test-appimage ignoré (mksquashfs/gcc/unsquashfs absents)'); process.exit(0); }
const { Jobs } = require('../src/jobs');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gd-ai-'));
fs.mkdirSync(path.join(tmp, 'AppDir/usr/bin'), { recursive: true });
fs.writeFileSync(path.join(tmp, 't.c'), 'int add(int a,int b){return a+b;} int main(){return add(1,2);}');
cp.execSync(`gcc t.c -o AppDir/usr/bin/hello && gcc -x c - -o rt <<< 'int main(){return 0;}' && mksquashfs AppDir fs.squashfs -noappend -quiet`, { cwd: tmp, shell: '/bin/bash' });
const rt = fs.readFileSync(path.join(tmp, 'rt')); rt.write('AI\x02', 8, 'latin1');
fs.writeFileSync(path.join(tmp, 'Hello.AppImage'), Buffer.concat([rt, fs.readFileSync(path.join(tmp, 'fs.squashfs'))]));
(async () => {
  const jobs = new Jobs({ dataDir: path.join(tmp, 'data'), cfg: () => ({ ghidraDir: '', concurrency: 2, timeoutMin: 1, funcTimeout: 10 }), emit: () => {} });
  await jobs.add([path.join(tmp, 'Hello.AppImage')]);
  const t0 = Date.now();
  while ([...jobs.jobs.values()].some((j) => ['queued', 'analyzing'].includes(j.status))) { if (Date.now() - t0 > 60000) throw new Error('timeout'); await new Promise((r) => setTimeout(r, 100)); }
  const all = [...jobs.jobs.values()];
  assert.equal(all.length, 2); assert.ok(all.every((j) => j.status === 'done'), all.map((j) => j.name + ':' + j.status + (j.error || '')).join(' '));
  console.log('TEST APPIMAGE OK'); process.exit(0);
})().catch((e) => { console.error(e); process.exit(1); });
