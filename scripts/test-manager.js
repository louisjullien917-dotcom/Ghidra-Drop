// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Test des plugins Ghidra (installation d'une extension .zip, liste, retrait) sans vrai Ghidra.
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { execFileSync } = require('child_process');
const M = require('../src/manager');

const tmp = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'gd-mgr-'));
const g = path.join(tmp, 'ghidra_99_PUBLIC');
fs.mkdirSync(path.join(g, 'support'), { recursive: true });
fs.mkdirSync(path.join(g, 'Ghidra'), { recursive: true });
fs.writeFileSync(path.join(g, 'support', 'analyzeHeadless'), '');
fs.mkdirSync(path.join(g, 'Extensions', 'Ghidra'), { recursive: true });
fs.writeFileSync(path.join(g, 'Ghidra', 'application.properties'), 'application.version=99.0\n');
// extension valide
const ext = path.join(tmp, 'src', 'Foo');
fs.mkdirSync(ext, { recursive: true });
fs.writeFileSync(path.join(ext, 'extension.properties'), 'name=Foo\ndescription=Plugin de test\nversion=99.0\n');
fs.mkdirSync(path.join(ext, 'lib'));
fs.writeFileSync(path.join(ext, 'lib', 'Foo.jar'), 'x');
const bundled = path.join(g, 'Extensions', 'Ghidra', 'ghidra_99.0_PUBLIC_20260101_Foo.zip');
execFileSync('zip', ['-qr', bundled, 'Foo'], { cwd: path.join(tmp, 'src') });
// zip invalide
fs.writeFileSync(path.join(tmp, 'bad.txt'), 'x');
execFileSync('zip', ['-q', path.join(tmp, 'bad.zip'), 'bad.txt'], { cwd: tmp });

(async () => {
  let l = M.listPlugins(g);
  assert.strictEqual(l.installed.length, 0);
  assert.strictEqual(l.bundled.length, 1);
  assert.strictEqual(l.bundled[0].name, 'Foo');
  assert.strictEqual(l.bundled[0].installed, false);
  assert.ok(l.writable);

  const logs = [];
  const top = await M.installPluginZip(g, bundled, (x) => logs.push(x));
  assert.strictEqual(top, 'Foo');
  l = M.listPlugins(g);
  assert.strictEqual(l.installed[0].name, 'Foo');
  assert.strictEqual(l.installed[0].version, '99.0');
  assert.ok(l.bundled[0].installed);
  assert.ok(fs.existsSync(path.join(g, 'Ghidra', 'Extensions', 'Foo', 'lib', 'Foo.jar')));

  await assert.rejects(() => M.installPluginZip(g, path.join(tmp, 'bad.zip'), () => {}), /extension\.properties/);
  await assert.rejects(() => M.installPluginUrl(g, 'http://exemple.com/x.zip', () => {}, () => {}), /https/);
  assert.throws(() => M.removePlugin(g, '../x'), /invalide/);
  M.removePlugin(g, 'Foo');
  assert.strictEqual(M.listPlugins(g).installed.length, 0);

  const tools = M.listTools({ dataDir: path.join(tmp, 'data'), cfg: { ghidraDir: g, javaHome: '' } });
  assert.ok(tools.find((t) => t.id === 'ghidra').installed);
  assert.ok(tools.find((t) => t.id === 'cfr') && !tools.find((t) => t.id === 'cfr').installed);
  console.log('TOUS LES TESTS PLUGINS PASSENT');
  fs.rmSync(tmp, { recursive: true, force: true });
})().catch((e) => { console.error('ÉCHEC', e); process.exit(1); });
