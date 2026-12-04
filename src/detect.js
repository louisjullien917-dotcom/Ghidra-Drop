'use strict';
// Détection du type de logiciel déposé (lecture des premiers octets, sans rien exécuter).
const fs = require('fs');
const crypto = require('crypto');
const { spawnSync } = require('child_process');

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
  const head = readHead(file);
  const out = { kind: 'unknown', format: 'Inconnu', arch: '', bits: 0, endian: '', type: '', note: '', supported: false, reason: '' };
  if (head.length < 4) {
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
    if (head.subarray(8, 11).toString('latin1') === 'AI\x02') out.note = 'AppImage : le code est dans l’exécutable ; le contenu embarqué (squashfs) n’est pas analysé.';
    out.supported = t !== 4;
    if (!out.supported) out.reason = 'Core dump : rien à décompiler.';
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
    return out;
  }
  if (m32 === 0xcafebabe) {
    // 0xCAFEBABE = classe Java (version majeure ≥ 45) ou Mach-O universel (nombre d'archs < 20)
    const major = head.readUInt16BE(6);
    if (major >= 45 && head.readUInt16BE(4) < 10) {
      out.kind = 'class';
      out.format = 'Classe Java (.class)';
      out.arch = 'JVM';
      out.reason = 'Bytecode Java : Ghidra ne le décompile pas en C. Utilisez un décompilateur Java (CFR, Fernflower…).';
      return out;
    }
    out.kind = 'macho';
    out.format = 'Mach-O universel (fat)';
    out.arch = 'multi-architectures';
    out.supported = true;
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
          out.note = 'Programme .NET (IL) : Ghidra ne voit que le petit lanceur natif. Pour le vrai code, utilisez ILSpy / dnSpy.';
        }
        out.supported = true;
        return out;
      }
    } catch {}
    out.kind = 'pe';
    out.format = 'MS-DOS (MZ)';
    out.arch = 'x86 16 bits';
    out.supported = true;
    return out;
  }

  // ---------- DEX ----------
  if (head.subarray(0, 4).toString('latin1') === 'dex\n') {
    out.kind = 'dex';
    out.format = 'Android DEX';
    out.arch = 'Dalvik';
    out.supported = true;
    return out;
  }

  // ---------- WebAssembly ----------
  if (head.readUInt32BE(0) === 0x0061736d) {
    out.kind = 'wasm';
    out.format = 'WebAssembly';
    out.arch = 'WASM';
    out.supported = true;
    out.note = 'Nécessite l’extension Ghidra WebAssembly ; sinon l’import échouera.';
    return out;
  }

  // ---------- ZIP : jar / apk / autre ----------
  if (head[0] === 0x50 && head[1] === 0x4b) {
    const names = zipNames(file);
    if (names.some((n) => n === 'AndroidManifest.xml') || names.some((n) => /^classes\d*\.dex$/.test(n))) {
      out.kind = 'apk';
      out.format = 'Application Android (APK)';
      out.arch = 'Dalvik + natif';
      out.supported = true;
      out.note = 'Ghidra importera le DEX et les bibliothèques natives (.so) contenues dans l’APK.';
    } else if (names.some((n) => n.endsWith('.class')) || /\.jar$/i.test(file)) {
      out.kind = 'jar';
      out.format = 'Archive Java (JAR)';
      out.arch = 'JVM';
      out.reason = 'Bytecode Java : Ghidra ne le décompile pas en C. Utilisez CFR, Fernflower ou JD-GUI.';
    } else {
      out.kind = 'archive';
      out.format = 'Archive ZIP';
      out.reason = 'Archive : décompressez-la puis déposez les exécutables qu’elle contient.';
    }
    return out;
  }

  // ---------- Archive .deb ----------
  if (head.subarray(0, 8).toString('latin1') === '!<arch>\n') {
    out.kind = 'archive';
    out.format = 'Archive ar / paquet .deb';
    out.reason = 'Paquet : extrayez-le (dpkg-deb -x) puis déposez les exécutables contenus.';
    return out;
  }

  // ---------- Scripts / texte ----------
  if (head[0] === 0x23 && head[1] === 0x21) {
    out.kind = 'script';
    out.format = 'Script (#!)';
    out.reason = 'Script texte : le code est déjà lisible, rien à décompiler.';
    return out;
  }
  if (isMostlyText(head)) {
    out.kind = 'text';
    out.format = 'Fichier texte';
    out.reason = 'Fichier texte : rien à décompiler.';
    return out;
  }

  out.reason = 'Format non reconnu : Ghidra ne sait pas quel processeur utiliser.';
  return out;
}

module.exports = { detect, sha256 };
