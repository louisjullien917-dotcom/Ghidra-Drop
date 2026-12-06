// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Détection d'obfuscation JavaScript (heuristiques sur le texte, sans exécuter ni parser le code).

function analyze(code) {
  const techniques = [];
  const len = code.length;
  if (len < 200) return { obfuscated: false, minified: false, techniques };
  const lines = code.split('\n').length;
  const minified = len / lines > 200 && len > 2000;

  const hexIds = (code.match(/\b_0x[0-9a-f]{3,8}\b/g) || []).length;
  if (hexIds >= 15) techniques.push('identifiants _0x (javascript-obfuscator)');
  if (/\bwhile\s*\(\s*(!!\s*\[\s*\]|true|1)\s*\)\s*\{\s*switch\s*\(/.test(code) && /['"][\d|]+['"]\s*\.split\(\s*['"]\|['"]\s*\)/.test(code)) techniques.push('aplatissement du flux de contrôle');
  if (/\beval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[dr]\s*\)/.test(code)) techniques.push('packer Dean Edwards (eval)');
  const sym = code.replace(/[^\[\]()!+]/g, '').length;
  if (len > 300 && sym / len > 0.95) techniques.push('JSFuck');
  if (/[ﾟωﾉΘДεΟ]{3,}/.test(code) && /ﾟДﾟ|ﾟωﾟ/.test(code)) techniques.push('aaencode');
  if (/\$=~\[\];\$=\{___:\+\+\$/.test(code)) techniques.push('jjencode');
  const hexStr = (code.match(/\\x[0-9a-fA-F]{2}/g) || []).length;
  const uniStr = (code.match(/\\u[0-9a-fA-F]{4}/g) || []).length;
  if (hexStr + uniStr > 60 && (hexStr + uniStr) / len > 0.01) techniques.push('chaînes en \\x / \\u');
  if (/\b(eval|Function)\s*\(\s*(atob|unescape|decodeURIComponent)\s*\(/.test(code) || /\beval\s*\(\s*String\.fromCharCode/.test(code)) techniques.push('code encodé puis exécuté (eval)');
  if (/\bparseInt\s*\([^)]*\)\s*\/\s*0x[0-9a-f]+\s*\*\s*\(?\s*-?\s*parseInt/i.test(code) && /\['push'\]\(\s*\w+\['shift'\]\(\)\s*\)|\.push\(\s*\w+\.shift\(\)\s*\)/.test(code)) techniques.push('tableau de chaînes rotatif');
  const bigArr = /\[\s*(['"][^'"\n]{0,40}['"]\s*,\s*){60,}/.test(code);
  if (bigArr && hexIds >= 5) techniques.push('grand tableau de chaînes');
  // noms très courts partout (minification agressive)
  const shortIds = (code.match(/\b[a-zA-Z_$]\b/g) || []).length;
  const mangled = shortIds / (len / 100) > 8;
  const obfuscated = techniques.length > 0;
  if (!obfuscated && minified && mangled) techniques.push('minifié / noms raccourcis');
  return { obfuscated, minified, mangled, techniques };
}

module.exports = { analyze };
