// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Vérifie la syntaxe de tous les fichiers .js du projet (sans dépendance).
const fs = require('fs'); const path = require('path'); const { spawnSync } = require('child_process');
const roots = ['src', 'scripts', 'ghidra_scripts'].map((d) => path.join(__dirname, '..', d));
let bad = 0; let n = 0;
const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) walk(p); else if (p.endsWith('.js')) { n++; const r = spawnSync(process.execPath, ['--check', p], { encoding: 'utf8' }); if (r.status !== 0) { bad++; console.error(r.stderr); } } } };
roots.filter(fs.existsSync).forEach(walk);
console.log(`${n} fichiers vérifiés, ${bad} erreur(s)`); process.exit(bad ? 1 : 0);
