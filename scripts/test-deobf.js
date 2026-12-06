// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Test de la désobfuscation sur des échantillons générés par javascript-obfuscator / jsfuck (passés en argument : dossier).
const fs = require('fs');
const path = require('path');
const assert = require('assert');
const { deobfuscateEntries, analyze } = require('../src/deobf');

const dir = process.argv[2] || path.join(__dirname, '..', 'tests', 'fixtures', 'obf');
const PACKED = "eval(function(p,a,c,k,e,d){e=function(c){return(c<a?'':e(parseInt(c/a)))+((c=c%a)>35?String.fromCharCode(c+29):c.toString(36))};if(!''.replace(/^/,String)){while(c--){d[e(c)]=k[c]||e(c)}k=[function(e){return d[e]}];e=function(){return'\\\\w+'};c=1};while(c--){if(k[c]){p=p.replace(new RegExp('\\\\b'+e(c)+'\\\\b','g'),k[c])}}return p}('0 1=\"2\";3(1);',4,4,'var|x|hello|console.log'.split('|'),0,{}))";
const BASE64 = 'eval(atob("Y29uc29sZS5sb2coImNhY2hlLXN1cHJpbWUiKTs="));' + '\n// padding\n'.repeat(5);

(async () => {
  const files = { o1: 'o1.js', o2: 'o2.js', o3: 'o3.js' };
  const entries = [];
  for (const [k, f] of Object.entries(files)) {
    if (dir && fs.existsSync(path.join(dir, f))) entries.push({ name: f, lang: 'js', code: fs.readFileSync(path.join(dir, f), 'utf8'), size: 0 });
  }
  entries.push({ name: 'packed.js', lang: 'js', code: PACKED + '\n' + '// '.repeat(80), size: 0 });
  entries.push({ name: 'b64.js', lang: 'js', code: BASE64 + 'var a = 1;\n'.repeat(30), size: 0 });
  entries.push({ name: 'normal.js', lang: 'js', code: 'function add(a, b) {\n  return a + b;\n}\n'.repeat(20), size: 0 });

  for (const e of entries) console.log(e.name, JSON.stringify(analyze(e.code).techniques));
  const logs = [];
  const sum = await deobfuscateEntries(entries, { log: (l) => { logs.push(l); console.log('  >', l); } });
  console.log('résumé', JSON.stringify(sum));
  const by = Object.fromEntries(entries.map((e) => [e.name, e]));
  assert.ok(!by['normal.js'].obf, 'le code normal ne doit pas être signalé');
  if (by['o1.js']) {
    const c = by['o1.js'].code;
    for (const needle of ['https://api.exemple.fr/v2/login', 'cle-secrete', 'trop court', 'charCodeAt']) assert.ok(c.includes(needle), 'o1 : « ' + needle + ' » doit réapparaître\n' + c.slice(0, 1500));
    assert.ok(!/_0x[0-9a-f]{4,}/.test(c), 'o1 : plus de noms _0x');
  }
  if (by['o2.js']) {
    const c = by['o2.js'].code;
    for (const needle of ['https://api.exemple.fr/v2/login', 'cle-secrete']) assert.ok(c.includes(needle), 'o2 : « ' + needle + ' » doit réapparaître\n' + c.slice(0, 2500));
    assert.ok(!/while\s*\(\s*(true|!!\[\])\s*\)/.test(c) || !/switch/.test(c), 'o2 : flux aplati remis en ordre');
  }
  if (by['o3.js']) assert.ok(by['o3.js'].code.includes('salut jsfuck'), 'jsfuck : ' + by['o3.js'].code.slice(0, 300));
  assert.ok(/var x = "hello"/.test(by['packed.js'].code) && /console\.log\(/.test(by['packed.js'].code), 'packer : ' + by['packed.js'].code.slice(0, 200));
  assert.ok(by['b64.js'].code.includes('cache-suprime'), 'eval(atob) : ' + by['b64.js'].code.slice(0, 200));
  if (process.env.SHOW) for (const n of ['o1.js', 'o2.js']) if (by[n]) console.log('\n=== ' + n + ' ===\n' + by[n].code);
  console.log('TOUS LES TESTS DESOBFUSCATION PASSENT');
})().catch((e) => { console.error('ÉCHEC', e.message); process.exit(1); });
