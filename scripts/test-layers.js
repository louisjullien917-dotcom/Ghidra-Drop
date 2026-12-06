// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Test des couches statiques (Python, PHP, Shell, PowerShell, Ruby, Perl). Argument : dossier d'échantillons (optionnel).
const fs = require('fs'); const path = require('path'); const assert = require('assert');
const { unwrap } = require('../src/deobf/layers');
const dir = process.argv[2] || path.join(__dirname, '..', 'tests', 'fixtures', 'layers');
if (!dir || !fs.existsSync(dir)) { console.log('échantillons absents : test ignoré'); process.exit(0); }
const want = { 'a.py': 'secret-python-token', 'b.py': 'secret-python-token', 'c.php': 'secret-php', 'd.sh': 'secret-shell', 'e.ps1': 'secret-ps', 'f.rb': 'secret-ruby', 'g.pl': 'secret-perl' };
for (const [f, needle] of Object.entries(want)) {
  const r = unwrap(fs.readFileSync(path.join(dir, f), 'utf8'), path.extname(f).slice(1));
  assert.ok(r && r.changed, f + ' doit être désobfusqué');
  assert.ok(r.code.includes(needle), f + ' : contenu décodé attendu\n' + r.code);
  console.log('ok', f, r.techniques.join(' ; '));
}
const h = unwrap(fs.readFileSync(path.join(dir, 'h.py'), 'utf8'), 'py');
assert.ok(h && !h.changed && h.notes.some((n) => /PyArmor/.test(n)));
assert.equal(unwrap('print("hello")\n'.repeat(5), 'py'), null);
console.log('TOUS LES TESTS COUCHES PASSENT');
