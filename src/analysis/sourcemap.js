// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Retrouve le code source d'origine à partir des source maps (fichiers .map ou data: URL en ligne).
const path = require('path');
const { extOf } = require('./../engines');

const clean = (p) => String(p || '').replace(/^(webpack|ng|vite|rollup|turbopack):\/\/\/?(\.\/)?/i, '').replace(/^[a-z]+:\/\//i, '').replace(/\?.*$/, '').split('/').filter((x) => x && x !== '.' && x !== '..').join('/');

/** Ajoute à `entries` les sources trouvées ; renvoie leur nombre. */
function expand(entries, { max = 3000 } = {}) {
  const maps = [];
  for (const e of entries) {
    if (!e.code) continue;
    if (/\.map$/i.test(e.name) && e.code.length < 60 * 1024 * 1024 && e.code.trimStart().startsWith('{')) maps.push({ from: e.name, text: e.code });
    const m = /\/\/[#@]\s*sourceMappingURL=data:application\/json[^,]*;base64,([A-Za-z0-9+/=]{40,})/.exec(e.code.slice(-400000));
    if (m) { try { maps.push({ from: e.name, text: Buffer.from(m[1], 'base64').toString('utf8') }); } catch {} }
  }
  const have = new Set(entries.map((e) => e.name));
  let added = 0;
  for (const mp of maps) {
    let j;
    try { j = JSON.parse(mp.text); } catch { continue; }
    if (!Array.isArray(j.sources) || !Array.isArray(j.sourcesContent)) continue;
    j.sources.forEach((src, i) => {
      const content = j.sourcesContent[i];
      if (typeof content !== 'string' || !content.trim() || added >= max) return;
      const name = 'source-map/' + (clean(src) || `source-${i}`);
      if (have.has(name) || /(^|\/)node_modules\//.test(name)) return;
      have.add(name);
      entries.push({ name, addr: 'source map', size: content.length, sig: mp.from, ext: false, thunk: false, ok: true, lang: extOf(name), code: content });
      added++;
    });
  }
  return added;
}

module.exports = { expand };
