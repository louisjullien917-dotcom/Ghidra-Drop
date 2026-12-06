// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Côté application : repère le code obfusqué dans les résultats et lance la désobfuscation
// dans un processus séparé (le processus principal reste fluide, un plantage n'emporte pas l'app).
const fs = require('../fsx');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const { analyze } = require('./detect');
const { unwrapEntries } = require('./layers');

const JS_EXT = new Set(['js', 'mjs', 'cjs', 'jsx']);
const MAX_FILE = 3 * 1024 * 1024;
const MAX_FILES = 60;

/**
 * entries : tableau d'entrées { name, lang, code }. Modifie en place :
 *   - entry.obf = { techniques, steps, changed }   (si du code obfusqué est détecté)
 *   - entry.orig = code d'origine, entry.code = code désobfusqué (si changé)
 * Renvoie { detected, changed, techniques }.
 */
async function deobfuscateEntries(entries, opts = {}) {
  const js = await deobfuscateJs(entries, opts);
  const other = unwrapEntries(entries, { log: opts.log });
  return { detected: js.detected + other.detected, changed: js.changed + other.changed, techniques: [...new Set([...js.techniques, ...other.techniques])] };
}

async function deobfuscateJs(entries, { log = () => {}, progress = () => {}, track = () => {}, timeoutMs = 4 * 60 * 1000 } = {}) {
  const todo = [];
  entries.forEach((e, i) => {
    if (!JS_EXT.has(e.lang) || !e.code || e.code.length > MAX_FILE) return;
    const a = analyze(e.code);
    if (a.obfuscated) { e.obf = { techniques: a.techniques, steps: [], changed: false }; todo.push({ i, name: e.name, code: e.code, techniques: a.techniques }); }
  });
  const summary = { detected: todo.length, changed: 0, techniques: [...new Set(todo.flatMap((x) => x.techniques))] };
  if (!todo.length) return summary;
  todo.sort((a, b) => a.code.length - b.code.length);
  const batch = todo.slice(0, MAX_FILES);
  if (todo.length > batch.length) log(`${todo.length} fichiers obfusqués : les ${batch.length} plus petits sont désobfusqués.`);
  log(`Code obfusqué détecté dans ${todo.length} fichier(s) : ${summary.techniques.join(', ')}.`);

  const tmp = path.join(os.tmpdir(), `gd-deobf-${process.pid}-${Date.now()}.json`);
  fs.writeFileSync(tmp, JSON.stringify(batch));
  const worker = path.join(__dirname, 'worker.js');
  let done = 0;
  await new Promise((resolve) => {
    const child = spawn(process.execPath, [worker, tmp], { env: { ELECTRON_RUN_AS_NODE: '1', PATH: process.env.PATH || '' }, stdio: ['ignore', 'pipe', 'pipe'], detached: true });
    track(child);
    const timer = setTimeout(() => { log('Désobfuscation interrompue (trop longue) : résultats partiels conservés.'); try { process.kill(-child.pid, 'SIGKILL'); } catch {} }, timeoutMs);
    let buf = '';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (d) => {
      buf += d;
      let k;
      while ((k = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, k);
        buf = buf.slice(k + 1);
        let r;
        try { r = JSON.parse(line); } catch { continue; }
        const e = entries[r.i];
        done++;
        progress(done / batch.length, `Désobfuscation ${done} / ${batch.length}`);
        if (!e) continue;
        if (r.error) { e.obf.error = r.error; log(`${e.name} : désobfuscation impossible (${r.error})`); continue; }
        if (r.changed && r.code && r.code !== e.code) {
          e.orig = e.code;
          e.code = r.code;
          e.size = r.code.length;
          e.obf.changed = true;
          e.obf.steps = r.steps;
          summary.changed++;
          log(`${e.name} : ${r.steps.join(', ') || 'remis en forme'}`);
        }
      }
    });
    child.stderr.on('data', () => {});
    child.on('error', () => { clearTimeout(timer); resolve(); });
    child.on('close', () => { clearTimeout(timer); resolve(); });
  });
  fs.rmSync(tmp, { force: true });
  return summary;
}

module.exports = { deobfuscateEntries, analyze };
