// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Détection du type de logiciel déposé (lecture des premiers octets, sans rien exécuter).
const fs = require('./fsx');
const crypto = require('crypto');
const path = require('path');
const { spawnSync } = require('child_process');
const { LANGS, extOf, looksText, which, findIlspy } = require('./engines');

const ELF_ARCH = {
  3: 'x86', 62: 'x86-64', 40: 'ARM', 183: 'AArch64', 8: 'MIPS', 10: 'MIPS', 243: 'RISC-V',
  20: 'PowerPC', 21: 'PowerPC64', 22: 'S390', 42: 'SuperH', 2: 'SPARC', 43: 'SPARC V9', 258: 'LoongArch', 94: 'Xtensa', 247: 'eBPF',
};
const PE_ARCH = { 0x14c: 'x86', 0x8664: 'x86-64', 0x1c0: 'ARM', 0x1c4: 'ARM (Thumb)', 0xaa64: 'AArch64', 0x200: 'IA-64', 0x5064: 'RISC-V 64' };
const MACHO_ARCH = { 7: 'x86', 0x01000007: 'x86-64', 12: 'ARM', 0x0100000c: 'AArch64', 18: 'PowerPC', 0x01000012: 'PowerPC64' };

function readHead(file, n = 4096) {
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.alloc(n);
    const r = fs.readSync(fd, buf, 0, n, 0);
    return buf.subarray(0, r);
  } finally {
    fs.closeSync(fd);
  }
}

function readAt(file, pos, n) {
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.alloc(n);
    const r = fs.readSync(fd, buf, 0, n, pos);
    return buf.subarray(0, r);
  } finally {
    fs.closeSync(fd);
  }
}

function sha256(file) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    fs.createReadStream(file)
      .on('data', (d) => h.update(d))
      .on('end', () => resolve(h.digest('hex')))
      .on('error', reject);
  });
}

function zipNames(file) {
  try {
    const r = spawnSync('unzip', ['-Z1', file], { encoding: 'utf8', maxBuffer: 32 * 1024 * 1024, timeout: 15000 });
    if (r.status === 0) return r.stdout.split('\n').filter(Boolean);
  } catch {}
  return [];
}

function isMostlyText(buf) {
  if (!buf.length) return false;
  let bad = 0;
  for (const b of buf) if (b === 0 || (b < 7) || (b > 13 && b < 32 && b !== 27)) bad++;
  return bad / buf.length < 0.01;
}

/**
 * Renvoie { kind, format, arch, bits, endian, type, note, supported, reason }
 * kind : elf | pe | macho | dex | class | jar | apk | wasm | script | text | archive | unknown
 */
function detect(file) {
  if (fs.statSync(file).isDirectory()) return detectDir(file);
  const head = readHead(file);
  const out = { kind: 'unknown', format: 'Inconnu', arch: '', bits: 0, endian: '', type: '', note: '', supported: false, reason: '', engine: '' };
  if (head.length < 4) {
    if (head.length && looksText(head)) {
      out.kind = 'source';
      out.format = 'Fichier texte';
      out.supported = true;
      out.engine = 'source';
      return out;
    }
    out.reason = 'Fichier vide ou trop petit.';
    return out;
  }

  // ---------- ELF ----------
  if (head.readUInt32BE(0) === 0x7f454c46) {
    const le = head[5] === 1;
    const u16 = (o) => (le ? head.readUInt16LE(o) : head.readUInt16BE(o));
    out.kind = 'elf';
    out.format = 'ELF (Linux / Unix)';
    out.bits = head[4] === 2 ? 64 : 32;
    out.endian = le ? 'little-endian' : 'big-endian';
    out.arch = ELF_ARCH[u16(18)] || `machine ${u16(18)}`;
    const t = u16(16);
    out.type = { 1: 'Objet relogeable', 2: 'Exécutable', 3: 'Exécutable PIE / bibliothèque', 4: 'Core dump' }[t] || '';
    out.supported = t !== 4;
    out.engine = 'ghidra';
    if (/^AI[\x01\x02]$/.test(head.subarray(8, 11).toString('latin1'))) {
      out.appimage = true;
      out.engine = 'portable';
      out.format = 'AppImage (application portable Linux)';
      out.note = 'AppImage : le contenu est extrait sans être exécuté, puis son application JavaScript ou ses programmes sont analysés.';
      return out;
    }
    if (!out.supported) out.reason = 'Core dump : rien à décompiler.';
    withElectron(out, file);
    return out;
  }

  // ---------- Mach-O ----------
  const m32 = head.readUInt32BE(0);
  if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(m32)) {
    const le = m32 === 0xcefaedfe || m32 === 0xcffaedfe;
    const cpu = le ? head.readUInt32LE(4) : head.readUInt32BE(4);
    out.kind = 'macho';
    out.format = 'Mach-O (macOS / iOS)';
    out.bits = m32 === 0xfeedfacf || m32 === 0xcffaedfe ? 64 : 32;
    out.endian = le ? 'little-endian' : 'big-endian';
    out.arch = MACHO_ARCH[cpu] || `cpu ${cpu}`;
    out.supported = true;
    out.engine = 'ghidra';
    withElectron(out, file);
    return out;
  }
  if (m32 === 0xcafebabe) {
    // 0xCAFEBABE = classe Java (version majeure ≥ 45) ou Mach-O universel (nombre d'archs < 20)
    const major = head.readUInt16BE(6);
    if (major >= 45 && head.readUInt16BE(4) < 10) {
      out.kind = 'class';
      out.format = 'Classe Java (.class)';
      out.arch = 'JVM';
      out.supported = true;
      out.engine = 'java';
      out.note = 'Bytecode Java : décompilé en source Java avec CFR (téléchargé au premier usage).';
      return out;
    }
    out.kind = 'macho';
    out.format = 'Mach-O universel (fat)';
    out.arch = 'multi-architectures';
    out.supported = true;
    out.engine = 'ghidra';
    return out;
  }

  // ---------- PE (exe / dll / sys) ----------
  if (head[0] === 0x4d && head[1] === 0x5a) {
    try {
      const peOff = head.readUInt32LE(0x3c);
      const pe = peOff + 280 <= head.length ? head : readAt(file, 0, peOff + 512);
      if (pe.subarray(peOff, peOff + 4).toString('latin1') === 'PE\0\0') {
        const machine = pe.readUInt16LE(peOff + 4);
        const chars = pe.readUInt16LE(peOff + 22);
        const magic = pe.readUInt16LE(peOff + 24);
        const plus = magic === 0x20b;
        out.kind = 'pe';
        out.format = 'PE (Windows)';
        out.bits = plus ? 64 : 32;
        out.endian = 'little-endian';
        out.arch = PE_ARCH[machine] || `machine 0x${machine.toString(16)}`;
        out.type = chars & 0x2000 ? 'Bibliothèque (DLL)' : 'Exécutable';
        const ddBase = peOff + 24 + (plus ? 112 : 96);
        const clrOff = ddBase + 14 * 8;
        if (clrOff + 8 <= pe.length && pe.readUInt32LE(clrOff) !== 0) {
          out.dotnet = true;
          if (findIlspy()) {
            out.engine = 'dotnet';
            out.format = 'PE .NET (C# / VB)';
            out.note = 'Programme .NET : décompilé en C# avec ILSpy (ilspycmd).';
          } else {
            out.note = 'Programme .NET (IL) : Ghidra ne voit que le lanceur natif. Installez ILSpy dans l’onglet Outils pour obtenir le vrai code C#.';
          }
        }
        out.supported = true;
        out.engine = out.engine || 'ghidra';
        withElectron(out, file);
        return out;
      }
    } catch {}
    out.kind = 'pe';
    out.format = 'MS-DOS (MZ)';
    out.arch = 'x86 16 bits';
    out.supported = true;
    out.engine = 'ghidra';
    return out;
  }

  // ---------- DEX ----------
  if (head.subarray(0, 4).toString('latin1') === 'dex\n') {
    out.kind = 'dex';
    out.format = 'Android DEX';
    out.arch = 'Dalvik';
    out.supported = true;
    out.engine = 'jadx';
    out.note = 'Décompilé en Java avec jadx (téléchargé au premier usage).';
    return out;
  }

  // ---------- Modèle de langage GGUF ----------
  if (head.subarray(0, 4).toString('latin1') === 'GGUF') {
    out.kind = 'gguf';
    out.format = 'Modèle d’IA GGUF (llama.cpp)';
    out.arch = 'GGUF';
    out.supported = true;
    out.engine = 'gguf';
    out.note = 'Modèle de langage : métadonnées, modèle de discussion, vocabulaire et tenseurs sont lus sans charger les poids.';
    return out;
  }

  // ---------- WebAssembly ----------
  if (head.readUInt32BE(0) === 0x0061736d) {
    out.kind = 'wasm';
    out.format = 'WebAssembly';
    out.arch = 'WASM';
    out.supported = true;
    out.engine = 'wasm';
    out.note = 'Module WebAssembly : converti en format texte WAT (wabt).';
    return out;
  }

  // ---------- Document Office ancien (OLE) : macros ----------
  if (head.length >= 8 && head.subarray(0, 8).equals(Buffer.from('d0cf11e0a1b11ae1', 'hex')) && /^(doc|dot|xls|xlt|xla|ppt|pps|pot)$/i.test(extOf(file))) {
    out.kind = 'office';
    out.format = 'Document Office (OLE)';
    out.arch = 'VBA';
    out.supported = true;
    out.engine = 'office';
    out.note = 'Les macros VBA sont extraites et décodées avec olevba (oletools).';
    return out;
  }

  // ---------- ZIP : jar / apk / autre ----------
  if (head[0] === 0x50 && head[1] === 0x4b) {
    const names = zipNames(file);
    if (names.some((n) => /(^|\/)vbaProject\.bin$/.test(n)) && /^(docm|dotm|xlsm|xltm|xlam|pptm|potm|ppsm|doc|xls|ppt|docx|xlsx|pptx)$/i.test(extOf(file))) {
      out.kind = 'office';
      out.format = 'Document Office avec macros';
      out.arch = 'VBA';
      out.supported = true;
      out.engine = 'office';
      out.note = 'Les macros VBA sont extraites et décodées avec olevba (oletools).';
      return out;
    }
    if (names.some((n) => n === 'AndroidManifest.xml') || names.some((n) => /^classes\d*\.dex$/.test(n))) {
      out.kind = 'apk';
      out.format = 'Application Android (APK)';
      out.arch = 'Dalvik + natif';
      out.supported = true;
      out.engine = 'jadx';
      out.note = 'Décompilé en Java avec jadx. Les bibliothèques natives (.so) : déposez-les séparément pour les analyser avec Ghidra.';
    } else if (names.some((n) => n.endsWith('.class')) || /\.jar$/i.test(file)) {
      out.kind = 'jar';
      out.format = 'Archive Java (JAR)';
      out.arch = 'JVM';
      out.supported = true;
      out.engine = 'java';
      out.note = 'Décompilé en source Java avec CFR (téléchargé au premier usage).';
    } else {
      out.kind = 'archive';
      out.format = 'Archive ZIP';
      out.supported = true;
      out.engine = 'archive';
      out.note = 'L’archive est extraite : les programmes qu’elle contient sont analysés séparément.';
    }
    return out;
  }

  // ---------- Archive .deb ----------
  if (head.subarray(0, 8).toString('latin1') === '!<arch>\n') {
    out.kind = 'archive';
    out.format = 'Paquet .deb';
    out.supported = true;
    out.engine = 'archive';
    out.note = 'Le paquet est extrait : les programmes qu’il contient sont analysés séparément.';
    return out;
  }

  // ---------- asar (Electron) ----------
  if (head.length >= 17 && head.readUInt32LE(0) === 4 && head.readUInt32LE(8) === head.readUInt32LE(4) - 4 && head[16] === 0x7b) {
    out.kind = 'asar';
    out.format = 'Archive Electron (.asar)';
    out.arch = 'JavaScript';
    out.supported = true;
    out.engine = 'asar';
    out.note = 'Application Electron : les fichiers JavaScript sont extraits et mis en forme (code minifié rendu lisible).';
    return out;
  }

  // ---------- Python bytecode ----------
  if (extOf(file) === 'pyc' && head[2] === 0x0d && head[3] === 0x0a) {
    out.kind = 'pyc';
    out.format = 'Python bytecode (.pyc)';
    out.arch = 'CPython';
    out.supported = true;
    out.engine = 'pyc';
    return out;
  }

  // ---------- Archives compressées ----------
  const isTar = head.length >= 265 && head.subarray(257, 262).toString('latin1') === 'ustar';
  const arch = (head[0] === 0x1f && head[1] === 0x8b && 'gzip') || (head.subarray(0, 6).equals(Buffer.from([0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) && 'xz') || (head.subarray(0, 3).toString('latin1') === 'BZh' && 'bzip2') || (isTar && 'tar') || (head.subarray(0, 2).toString('latin1') === '7z' && head[2] === 0xbc && '7z');
  if (arch) {
    out.kind = 'archive';
    out.format = `Archive ${arch}`;
    out.engine = 'archive';
    out.supported = arch !== '7z' || !!(which('7zz') || which('7z'));
    if (out.supported) out.note = 'L’archive est extraite : les programmes qu’elle contient sont analysés séparément.';
    else out.reason = 'Archive 7z : installez p7zip-full (sudo apt install p7zip-full).';
    return out;
  }

  // ---------- Code source / texte ----------
  const e = extOf(file);
  if (head[0] === 0x23 && head[1] === 0x21) out.format = 'Script (#!)';
  if (LANGS[e] || (head[0] === 0x23 && head[1] === 0x21) || looksText(head)) {
    if (!looksText(head)) {
      out.reason = 'Fichier binaire non reconnu.';
      return out;
    }
    out.kind = 'source';
    out.format = LANGS[e] ? `Code source ${LANGS[e]}` : out.format !== 'Inconnu' ? out.format : 'Fichier texte';
    out.arch = LANGS[e] || '';
    out.supported = true;
    out.engine = 'source';
    out.note = 'Code source : affiché avec coloration ; le code obfusqué ou minifié est désobfusqué / remis en forme automatiquement.';
    return out;
  }

  out.reason = 'Format non reconnu : Ghidra ne sait pas quel processeur utiliser.';
  return out;
}

/** Cherche l'app.asar d'une application Electron installée à côté d'un exécutable. */
function electronAsarFor(file) {
  const d = path.dirname(file);
  for (const c of [path.join(d, 'resources', 'app.asar'), path.join(d, '..', 'Resources', 'app.asar'), path.join(d, '..', 'resources', 'app.asar'), path.join(d, 'resources', 'app')]) {
    try { if (fs.existsSync(c)) return path.resolve(c); } catch {}
  }
  return '';
}
function withElectron(out, file) {
  const a = electronAsarFor(file);
  if (a) {
    out.electron = a;
    out.engine = 'portable';
    out.format = 'Application Electron (' + out.format + ')';
    out.note = 'Application Electron détectée : seul son code JavaScript (app.asar) est analysé, le moteur Chromium n’a pas d’intérêt.';
  }
}

function detectDir(dir) {
  const out = { kind: 'srcdir', format: 'Dossier de code source', arch: '', bits: 0, endian: '', type: 'Dossier', note: 'Tous les fichiers de code du dossier sont lus (node_modules et .git ignorés).', supported: true, reason: '', engine: 'source' };
  for (const c of [path.join(dir, 'resources', 'app.asar'), path.join(dir, 'Contents', 'Resources', 'app.asar'), path.join(dir, 'app.asar'), path.join(dir, 'resources', 'app', 'package.json') && path.join(dir, 'resources', 'app')]) {
    if (c && fs.existsSync(c) && !out.electron) out.electron = c;
  }
  if (out.electron) { out.engine = 'portable'; out.format = 'Application Electron portable (dossier)'; out.note = 'Application Electron : son code JavaScript est extrait et analysé.'; }
  if (fs.existsSync(path.join(dir, 'package.json'))) out.format = 'Projet Node / Electron';
  else if (fs.existsSync(path.join(dir, 'CMakeLists.txt')) || fs.existsSync(path.join(dir, 'Makefile'))) out.format = 'Projet C / C++';
  return out;
}

module.exports = { detect, sha256 };
