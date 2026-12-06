// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// File d'attente d'analyses : plusieurs logiciels en même temps (concurrence réglable).
const fs = require('./fsx');
const path = require('path');
const crypto = require('crypto');
const { detect, sha256 } = require('./detect');
const G = require('./ghidra');
const { ENGINES, writeResult, sniff } = require('./engines');
const { deobfuscateEntries } = require('./deobf');
const nativeDeobf = require('./deobf/native');
const { extract: extractIocs } = require('./analysis/ioc');
const { expand: expandSourceMaps } = require('./analysis/sourcemap');

class Jobs {
  /**
   * @param {object} o
   * @param {string} o.dataDir     dossier de données (userData)
   * @param {() => object} o.cfg   configuration courante
   * @param {(ev: string, payload: any) => void} o.emit
   */
  constructor({ dataDir, cfg, emit }) {
    this.dataDir = dataDir;
    this.cfg = cfg;
    this.emit = emit;
    this.jobs = new Map();
    this.running = new Map(); // id -> { child }
    this.fnCache = new Map(); // id -> tableau de fonctions
    this.file = path.join(dataDir, 'jobs.json');
    this.load();
  }

  outDir(id) { return path.join(this.dataDir, 'analyses', id); }

  load() {
    try {
      const arr = JSON.parse(fs.readFileSync(this.file, 'utf8'));
      for (const j of arr) {
        // une analyse interrompue par un arrêt de l'app repasse en erreur
        if (j.status === 'analyzing' || j.status === 'queued') {
          j.status = 'error';
          j.error = 'Analyse interrompue (l’application a été fermée).';
          j.pct = 0;
        }
        this.jobs.set(j.id, j);
      }
    } catch {}
  }

  save() {
    try {
      fs.mkdirSync(this.dataDir, { recursive: true });
      fs.writeFileSync(this.file, JSON.stringify([...this.jobs.values()].map((j) => ({ ...j, log: undefined })), null, 1));
    } catch {}
  }

  list() { return [...this.jobs.values()].map(pub); }

  update(j, patch) {
    Object.assign(j, patch);
    this.emit('job', pub(j));
  }

  log(j, line) {
    try {
      fs.mkdirSync(this.outDir(j.id), { recursive: true });
      fs.appendFileSync(path.join(this.outDir(j.id), 'log.txt'), line + '\n');
    } catch {}
    this.emit('log', { id: j.id, line });
  }

  readLog(id) {
    try {
      const t = fs.readFileSync(path.join(this.outDir(id), 'log.txt'), 'utf8').split('\n');
      return t.slice(-1500).join('\n');
    } catch {
      return '';
    }
  }

  /** Ajoute des fichiers / dossiers (chemins absolus ou {path, name}). Renvoie les jobs créés. */
  async add(items) {
    const created = [];
    const queue = items.map((i) => (typeof i === 'string' ? { path: i } : i));
    const seen = new Set([...this.jobs.values()].filter((j) => ['queued', 'analyzing'].includes(j.status)).map((j) => j.path));
    for (let qi = 0; qi < queue.length; qi++) {
      const it = queue[qi];
      const p = it.path;
      let st;
      try { st = fs.statSync(p); } catch { continue; }
      if (seen.has(p)) continue;
      seen.add(p);
      const id = crypto.randomBytes(6).toString('hex');
      let info;
      try { info = detect(p); } catch (e) { info = { kind: 'unknown', format: 'Illisible', supported: false, reason: e.message, engine: '' }; }
      const j = {
        id, path: p, name: it.name || path.basename(p), size: st.isDirectory() ? dirSize(p) : st.size, addedAt: Date.now() + created.length,
        det: info, status: info.supported ? 'queued' : 'unsupported', parent: it.parent || null,
        pct: 0, step: info.supported ? 'En attente' : info.reason, error: info.supported ? null : info.reason,
        sha256: '', meta: null, stats: null, durationMs: 0,
      };
      this.jobs.set(id, j);
      created.push(pub(j));
      this.emit('job', pub(j));
      if (!st.isDirectory()) sha256(p).then((h) => { j.sha256 = h; this.emit('job', pub(j)); this.save(); }).catch(() => {});
    }
    this.save();
    this.pump();
    return created;
  }

  pump() {
    const max = Math.max(1, Number(this.cfg().concurrency) || 2);
    for (const j of this.jobs.values()) {
      if (this.running.size >= max) break;
      if (j.status === 'queued' && !this.running.has(j.id)) this.start(j);
    }
  }

  async start(j) {
    if (j.det?.engine === 'ghidra' && ['elf', 'pe'].includes(j.det.kind)) {
      // un exe/ELF peut être une app JS portable ou un bundle (pkg, nexe, Bun, Deno, SEA)
      this.running.set(j.id, {});
      this.update(j, { status: 'analyzing', pct: 0.01, step: 'Détection du type d’application…' });
      let s = null;
      try { s = await sniff(j); } catch {}
      if (s) { j.det.engine = s.engine; j.det.format = s.format; j.det.note = s.note; this.log(j, s.note); }
      this.running.delete(j.id);
    }
    if (j.det?.engine && j.det.engine !== 'ghidra') return this.startEngine(j);
    const c = this.cfg();
    let target = j.path;
    if (['elf', 'pe'].includes(j.det?.kind)) {
      try {
        const ins = nativeDeobf.inspect(j.path);
        if (ins.packers.length) {
          this.log(j, `Packer détecté : ${ins.packers.join(', ')} (entropie ${ins.entropy}).`);
          if (ins.upx) {
            const u = await nativeDeobf.unpackUpx(j.path, path.join(this.dataDir, 'unpacked', j.id));
            if (u.ok) { target = u.path; this.log(j, 'UPX retiré : le programme dépaqueté est analysé.'); } else this.log(j, 'UPX : ' + u.reason);
          } else this.log(j, 'Ce packer ne se retire pas automatiquement : la décompilation sera très partielle.');
          j.packed = ins.packers;
        } else if (ins.entropy > 7.5 && ins.size > 100000) {
          this.log(j, `Entropie très élevée (${ins.entropy}/8) : le programme est probablement packé ou chiffré.`);
          j.packed = ['entropie élevée'];
        }
      } catch {}
    }
    const gdir = G.findGhidra(this.dataDir, c.ghidraDir);
    if (!gdir && ['elf', 'pe'].includes(j.det?.kind) && require('./engines').which('objdump')) {
      j.det.engine = 'disasm';
      j.det.note = 'Ghidra est absent : désassemblage seulement (objdump). Installez Ghidra dans l’onglet Outils pour obtenir du code C.';
      this.log(j, j.det.note);
      return this.startEngine(j);
    }
    if (!gdir) {
      this.update(j, { status: 'error', error: 'Ghidra est introuvable. Installez-le dans Réglages.', step: 'Ghidra manquant', pct: 0 });
      this.save();
      return;
    }
    const jv = G.findJava(c.javaHome);
    if (!jv.java && ['elf', 'pe'].includes(j.det?.kind) && require('./engines').which('objdump')) {
      j.det.engine = 'disasm';
      j.det.note = 'Java est introuvable : désassemblage seulement (objdump). Installez openjdk-21-jdk pour obtenir du code C.';
      this.log(j, j.det.note);
      return this.startEngine(j);
    }
    if (!jv.java) {
      this.update(j, { status: 'error', error: 'Java est introuvable (installez openjdk-21-jdk).', step: 'Java manquant', pct: 0 });
      this.save();
      return;
    }

    const out = this.outDir(j.id);
    fs.rmSync(out, { recursive: true, force: true });
    fs.mkdirSync(out, { recursive: true });
    this.fnCache.delete(j.id);
    this.running.set(j.id, {});
    const t0 = Date.now();
    this.update(j, { status: 'analyzing', pct: 0.02, step: 'Démarrage de Ghidra…', error: null, meta: null, stats: null });

    let last = '';
    let pct = 0.02;
    const bump = (p, step) => {
      if (p > pct) pct = p;
      this.update(j, { pct, step: step || j.step });
    };
    const onLine = (line) => {
      this.log(j, line);
      let m;
      if ((m = /@@PROGRESS (\d+) (\d+)/.exec(line))) {
        const [a, b] = [Number(m[1]), Math.max(1, Number(m[2]))];
        pct = 0.4 + 0.58 * (a / b);
        this.update(j, { pct, step: `Décompilation ${a} / ${b} fonctions` });
      } else if ((m = /@@TOTAL (\d+)/.exec(line))) bump(0.4, `Décompilation de ${m[1]} fonctions…`);
      else if (/@@DONE/.test(line)) bump(0.99, 'Écriture des résultats…');
      else if (/Import succeeded|IMPORTING:|Importing file/i.test(line)) bump(0.15, 'Import du fichier…');
      else if (/Analyz|ANALYZING/i.test(line)) bump(0.25, 'Analyse automatique…');
      else if (/Compiling script|ExportDecompiled\.java/i.test(line)) bump(0.38, 'Préparation du script…');
      if (/ERROR|Exception|Unable to|Import failed|No load spec|not supported/i.test(line) && !/^INFO/.test(line)) last = line;
    };

    let res;
    try {
      const run = G.runAnalysis(
        {
          ghidraDir: gdir, file: target, projectDir: path.join(this.dataDir, 'projects'), projectName: 'p' + j.id,
          scriptDir: path.join(this.dataDir, 'scripts'), outDir: out,
          timeoutSec: (Number(c.timeoutMin) || 15) * 60, funcTimeout: Number(c.funcTimeout) || 60, javaHome: c.javaHome,
        },
        onLine
      );
      this.running.set(j.id, { child: run.child });
      res = await run.done;
    } catch (e) {
      res = { code: -1 };
      last = e.message;
    }
    const wasCancelled = this.running.get(j.id)?.cancelled;
    this.running.delete(j.id);
    fs.rmSync(path.join(this.dataDir, 'unpacked', j.id), { recursive: true, force: true });
    fs.rmSync(path.join(this.dataDir, 'projects', 'p' + j.id + '.rep'), { recursive: true, force: true });
    fs.rmSync(path.join(this.dataDir, 'projects', 'p' + j.id + '.gpr'), { force: true });
    // Ghidra a échoué sur un programme natif : on bascule sur objdump plutôt que d'afficher une erreur
    const produced = fs.existsSync(path.join(out, 'functions.json')) && fs.existsSync(path.join(out, 'meta.json'));
    if (!wasCancelled && !produced && ['elf', 'pe'].includes(j.det?.kind) && require('./engines').which('objdump')) {
      this.log(j, 'Ghidra n’a pas pu analyser ce fichier' + (last ? ' (' + last + ')' : ` (code ${res.code})`) + ' : désassemblage de secours avec objdump.');
      j.det.engine = 'disasm';
      j.det.note = 'Ghidra a échoué sur ce fichier' + (last ? ' : ' + last.slice(0, 160) : '') + '. Désassemblage objdump affiché à la place.';
      await this.startEngine(j);
      if (j.status === 'error') this.update(j, { error: `${last || 'Ghidra a échoué'} (désassemblage de secours impossible : ${j.error || 'aucun résultat'})` });
      return;
    }
    this.finalize(j, out, t0, { wasCancelled, last, code: res.code });
  }

  /** Moteurs autres que Ghidra (asar, source, Java, Android, Python, .NET, archives). */
  async startEngine(j) {
    const c = this.cfg();
    const out = this.outDir(j.id);
    fs.rmSync(out, { recursive: true, force: true });
    fs.mkdirSync(out, { recursive: true });
    this.fnCache.delete(j.id);
    this.running.set(j.id, {});
    const t0 = Date.now();
    this.update(j, { status: 'analyzing', pct: 0.02, step: 'Démarrage…', error: null, meta: null, stats: null });
    let pct = 0.02;
    let last = '';
    const ctx = {
      out, dataDir: this.dataDir, cfg: c,
      log: (l) => { this.log(j, l); if (/ERROR|Exception|échou/i.test(l)) last = l; },
      progress: (p, step) => { if (p > pct) pct = p; this.update(j, { pct, step: step || j.step }); },
      track: (child) => { this.running.set(j.id, { ...(this.running.get(j.id) || {}), child }); },
      javaEnv: () => {
        const jv = G.findJava(c.javaHome);
        if (!jv.java) throw new Error('Java est introuvable (sudo apt install openjdk-21-jdk).');
        const home = c.javaHome || process.env.JAVA_HOME || '';
        const env = { ...process.env };
        if (home) { env.JAVA_HOME = home; env.PATH = `${path.join(home, 'bin')}${path.delimiter}${env.PATH || ''}`; }
        return { java: home ? path.join(home, 'bin', 'java') : 'java', env };
      },
    };
    let res = null;
    let obf = null;
    try {
      res = await ENGINES[j.det.engine](j, ctx);
      if (this.running.get(j.id)?.cancelled) throw new Error('cancelled');
      if (res.entries?.length) {
        try {
          this.update(j, { pct: 0.85, step: 'Recherche de code obfusqué…' });
          const d = await deobfuscateEntries(res.entries, { log: ctx.log, progress: ctx.progress, track: ctx.track });
          obf = d;
          if (d.detected) this.log(j, `Code obfusqué détecté dans ${d.detected} fichier(s) (${d.techniques.join(', ')}) ; ${d.changed} désobfusqué(s).`);
        } catch (e) { this.log(j, 'Désobfuscation ignorée : ' + e.message); }
      }
      try {
        const n = expandSourceMaps(res.entries);
        if (n) this.log(j, `${n} fichier(s) source d’origine retrouvé(s) grâce aux source maps.`);
      } catch {}
      this.update(j, { pct: 0.92, step: 'Écriture des résultats…' });
      writeResult(out, { name: j.name, ...res.meta }, res.entries);
      if (res.note) this.log(j, res.note);
      if (res.children?.length) {
        const kids = await this.add(res.children);
        this.log(j, `${kids.length} analyse(s) ajoutée(s).`);
      }
    } catch (e) {
      if (e.message !== 'cancelled') last = e.message;
    }
    const wasCancelled = this.running.get(j.id)?.cancelled;
    this.running.delete(j.id);
    this.finalize(j, out, t0, { wasCancelled, last, code: res ? 0 : 1, unit: 'fichiers', obf });
  }

  finalize(j, out, t0, { wasCancelled, last, code, unit, obf }) {
    const durationMs = Date.now() - t0;
    const hasOut = fs.existsSync(path.join(out, 'functions.json')) && fs.existsSync(path.join(out, 'meta.json'));
    if (wasCancelled) {
      this.update(j, { status: 'cancelled', step: 'Annulé', pct: 0, durationMs });
    } else if (hasOut) {
      let meta = null;
      try { meta = JSON.parse(fs.readFileSync(path.join(out, 'meta.json'), 'utf8')); } catch {}
      try {
        if (meta && !meta.iocs) {
          meta.iocs = extractIocs(this.functions(j.id));
          fs.writeFileSync(path.join(out, 'meta.json'), JSON.stringify(meta));
        }
      } catch {}
      let stats = null;
      try {
        const fns = this.functions(j.id);
        stats = { total: fns.length, decompiled: fns.filter((f) => f.ok).length, external: fns.filter((f) => f.ext).length, failed: fns.filter((f) => !f.ok && !f.ext).length, unit: unit || 'fonctions' };
        const o = fns.filter((f) => f.obf);
        stats.obfuscated = o.length;
        stats.deobfuscated = o.filter((f) => f.obf.changed).length;
      } catch (e) {
        last = 'Résultat illisible : ' + e.message;
      }
      if (stats) this.update(j, { status: 'done', pct: 1, step: 'Terminé', meta, stats, durationMs });
      else this.update(j, { status: 'error', error: last, step: 'Erreur', durationMs });
    } else {
      this.update(j, {
        status: 'error', pct: 0, step: 'Erreur', durationMs,
        error: last || (code === 0 ? 'Aucun résultat produit (format non importable ?).' : `L’analyse s’est arrêtée (code ${code}).`),
      });
    }
    this.save();
    this.pump();
  }

  retry(id) {
    const j = this.mustGet(id);
    if (this.running.has(id)) return pub(j);
    if (!j.det?.supported) throw new Error('Ce format n’est pas pris en charge.');
    if (!fs.existsSync(j.path)) throw new Error('Le fichier d’origine a été déplacé ou supprimé.');
    j.det = detect(j.path);
    this.update(j, { status: 'queued', pct: 0, step: 'En attente', error: null });
    this.pump();
    return pub(j);
  }

  cancel(id) {
    const j = this.mustGet(id);
    const r = this.running.get(id);
    if (r?.child) {
      r.cancelled = true;
      G.killTree(r.child);
    } else if (j.status === 'queued') {
      this.update(j, { status: 'cancelled', step: 'Annulé', pct: 0 });
      this.save();
    }
    return pub(j);
  }

  cancelAll() {
    for (const id of this.jobs.keys()) {
      const j = this.jobs.get(id);
      if (j.status === 'analyzing' || j.status === 'queued') this.cancel(id);
    }
  }

  remove(id) {
    const j = this.mustGet(id);
    if (this.running.has(id)) this.cancel(id);
    this.jobs.delete(id);
    this.fnCache.delete(id);
    fs.rmSync(this.outDir(id), { recursive: true, force: true });
    fs.rmSync(path.join(this.dataDir, 'extract', id), { recursive: true, force: true });
    this.save();
    this.emit('removed', id);
    return j.id;
  }

  clearFinished() {
    for (const j of [...this.jobs.values()]) if (['done', 'error', 'unsupported', 'cancelled'].includes(j.status)) this.remove(j.id);
  }

  mustGet(id) {
    const j = this.jobs.get(id);
    if (!j) throw new Error('Analyse inconnue.');
    return j;
  }

  /* ---------- résultats ---------- */
  functions(id) {
    if (this.fnCache.has(id)) return this.fnCache.get(id);
    const arr = JSON.parse(fs.readFileSync(path.join(this.outDir(id), 'functions.json'), 'utf8'));
    arr.forEach((f, i) => { f.i = i; });
    this.fnCache.set(id, arr);
    if (this.fnCache.size > 3) this.fnCache.delete(this.fnCache.keys().next().value);
    return arr;
  }

  functionList(id) {
    return this.functions(id).map(({ code, orig, ...rest }) => ({ ...rest, hasOrig: !!orig }));
  }

  original(id, i) {
    const f = this.functions(id)[i];
    if (!f) throw new Error('Fonction inconnue.');
    return f.orig || f.code;
  }

  code(id, i) {
    const f = this.functions(id)[i];
    if (!f) throw new Error('Fonction inconnue.');
    return f.code;
  }

  /** Recherche plein texte dans les noms, adresses et le code C. Renvoie les indices. */
  grep(id, query) {
    const q = String(query || '').toLowerCase();
    if (!q) return null;
    const out = [];
    for (const f of this.functions(id)) {
      if (f.name.toLowerCase().includes(q) || f.addr.toLowerCase().includes(q) || f.code.toLowerCase().includes(q)) {
        out.push(f.i);
        if (out.length >= 2000) break;
      }
    }
    return out;
  }
}

function dirSize(d, depth = 0) {
  let n = 0;
  try {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (e.isSymbolicLink()) continue;
      const f = path.join(d, e.name);
      if (e.isDirectory()) { if (depth < 6 && e.name !== 'node_modules' && e.name !== '.git') n += dirSize(f, depth + 1); } else n += fs.statSync(f).size;
    }
  } catch {}
  return n;
}

function pub(j) {
  const { log, ...rest } = j;
  return rest;
}

module.exports = { Jobs };
