// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Vérifie que le runtime embarqué est trouvé sans rien d'installé sur le système (PATH vide, pas de JAVA_HOME).
const path = require('path'); const fs = require('fs'); const assert = require('assert');
const dir = path.join(__dirname, '..', 'runtime', `${process.platform === 'win32' ? 'win' : process.platform === 'darwin' ? 'mac' : 'linux'}-${process.arch}`);
if (!fs.existsSync(path.join(dir, 'jdk'))) { console.log('runtime absent (npm run fetch-runtime) : test ignoré'); process.exit(0); }
process.env.GD_RUNTIME = dir; delete process.env.JAVA_HOME; process.env.PATH = '/nonexistent';
const RT = require('../src/runtime'); const G = require('../src/ghidra'); const M = require('../src/manager');
RT.apply();
const jv = G.findJava('');
assert.ok(jv.java && jv.javac && jv.java.major >= 21, 'Java et javac embarqués attendus : ' + JSON.stringify(jv));
assert.equal(process.env.JAVA_HOME, RT.jdkHome());
const tools = M.listTools({ dataDir: '/tmp/gd-none', cfg: {} });
const by = Object.fromEntries(tools.map((t) => [t.id, t]));
assert.ok(by.jdk.bundled && by.jdk.installed, 'JDK doit être « Inclus »');
console.log('inclus :', tools.filter((t) => t.bundled).map((t) => t.id).join(', '));
console.log('TEST RUNTIME OK (java ' + jv.java.major + ')');
