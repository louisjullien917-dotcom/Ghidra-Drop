'use strict';
// File d'attente d'analyses : plusieurs logiciels en même temps (concurrence réglable).
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { detect, sha256 } = require('./detect');
const G = require('./ghidra');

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

  /** Ajoute des fichiers (chemins absolus). Renvoie les jobs créés. */
  async add(paths) {
    const created = [];
    for (const p of paths) {
      let st;
      try { st = fs.statSync(p); } catch { continue; }
      if (st.isDirectory()) continue;
      const id = crypto.randomBytes(6).toString('hex');
      const info = detect(p);
      const j = {
        id, path: p, name: path.basename(p), size: st.size, addedAt: Date.now() + created.length,
        det: info, status: info.supported ? 'queued' : 'unsupported',
        pct: 0, step: info.supported ? 'En attente' : info.reason, error: info.supported ? null : info.reason,
        sha256: '', meta: null, stats: null, durationMs: 0,
      };
      this.jobs.set(id, j);
      created.push(pub(j));
      this.emit('job', pub(j));
      sha256(p).then((h) => { j.sha256 = h; this.emit('job', pub(j)); this.save(); }).catch(() => {});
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
    const c = this.cfg();
    const gdir = G.findGhidra(this.dataDir, c.ghidraDir);
    if (!gdir) {
      this.update(j, { status: 'error', error: 'Ghidra est introuvable. Installez-le dans Réglages.', step: 'Ghidra manquant', pct: 0 });
      this.save();
      return;
    }
    const jv = G.findJava(c.javaHome);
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
          ghidraDir: gdir, file: j.path, projectDir: path.join(this.dataDir, 'projects'), projectName: 'p' + j.id,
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
    fs.rmSync(path.join(this.dataDir, 'projects', 'p' + j.id + '.rep'), { recursive: true, force: true });
    fs.rmSync(path.join(this.dataDir, 'projects', 'p' + j.id + '.gpr'), { force: true });

    const durationMs = Date.now() - t0;
    const hasOut = fs.existsSync(path.join(out, 'functions.json')) && fs.existsSync(path.join(out, 'meta.json'));
    if (wasCancelled) {
      this.update(j, { status: 'cancelled', step: 'Annulé', pct: 0, durationMs });
    } else if (hasOut) {
      let meta = null;
      try { meta = JSON.parse(fs.readFileSync(path.join(out, 'meta.json'), 'utf8')); } catch {}
      let stats = null;
      try {
        const fns = this.functions(j.id);
        stats = { total: fns.length, decompiled: fns.filter((f) => f.ok).length, external: fns.filter((f) => f.ext).length, failed: fns.filter((f) => !f.ok && !f.ext).length };
      } catch (e) {
        last = 'Résultat illisible : ' + e.message;
      }
      if (stats) this.update(j, { status: 'done', pct: 1, step: 'Terminé', meta, stats, durationMs });
      else this.update(j, { status: 'error', error: last, step: 'Erreur', durationMs });
    } else {
      this.update(j, {
        status: 'error', pct: 0, step: 'Erreur', durationMs,
        error: last || (res.code === 0 ? 'Ghidra n’a produit aucun résultat (format non importable ?).' : `Ghidra s’est arrêté (code ${res.code}).`),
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
    return this.functions(id).map(({ code, ...rest }) => rest);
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

function pub(j) {
  const { log, ...rest } = j;
  return rest;
}

module.exports = { Jobs };
