// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
const { app, BrowserWindow, ipcMain, dialog, shell } = require('electron');
const path = require('path');
const fs = require('fs');
const { Jobs } = require('./jobs');
const { toolsStatus } = require('./engines');
const G = require('./ghidra');
const M = require('./manager');
const engines = require('./engines');
const RT = require('./runtime');
const AI = require('./ai');
const BP = require('./binpatch');
const AE = require('./asmedit');
RT.apply(); // JDK / outils embarqués en tête du PATH

/* ------------------------------------------------------------------ */
/*  Configuration                                                      */
/* ------------------------------------------------------------------ */
const cfgFile = () => path.join(app.getPath('userData'), 'config.json');
let cfg = { ghidraDir: '', javaHome: '', aiModel: '', concurrency: 2, timeoutMin: 15, funcTimeout: 60, checkUpdates: true };
function loadCfg() {
  try { cfg = { ...cfg, ...JSON.parse(fs.readFileSync(cfgFile(), 'utf8')) }; } catch {}
}
function saveCfg() {
  fs.mkdirSync(path.dirname(cfgFile()), { recursive: true });
  fs.writeFileSync(cfgFile(), JSON.stringify(cfg, null, 2));
}

let win = null;
const send = (ch, d) => win && !win.isDestroyed() && win.webContents.send(ch, d);
let jobs = null;

/** Copie le script Ghidra dans un dossier modifiable (Ghidra le compile à côté). */
function installScripts() {
  const src = app.isPackaged ? path.join(process.resourcesPath, 'ghidra_scripts') : path.join(__dirname, '..', 'ghidra_scripts');
  const dst = path.join(app.getPath('userData'), 'scripts');
  fs.mkdirSync(dst, { recursive: true });
  for (const f of fs.readdirSync(src)) fs.copyFileSync(path.join(src, f), path.join(dst, f));
}

/* ------------------------------------------------------------------ */
/*  Détection de l'environnement                                       */
/* ------------------------------------------------------------------ */
const PKG = require('../package.json');
const repoUrl = () => String((PKG.repository && PKG.repository.url) || '').replace(/^git\+/, '').replace(/\.git$/, '');
const repoReady = () => /^https:\/\/github\.com\/[^/]+\/[^/]+$/.test(repoUrl()) && !/VOTRE-PSEUDO/.test(repoUrl());
function aboutInfo() {
  return { name: 'Ghidra Drop', version: app.getVersion(), license: PKG.license, repo: repoReady() ? repoUrl() : '', electron: process.versions.electron, bundled: RT.bundled() };
}
const newer = (a, b) => { const x = String(a).replace(/^v/, '').split('.').map(Number); const y = String(b).replace(/^v/, '').split('.').map(Number); for (let i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0); } return false; };
/** Interroge uniquement l'API publique des releases GitHub du dépôt ; aucune donnée envoyée, aucun identifiant. */
async function checkUpdate() {
  if (!repoReady()) return { ok: false, reason: 'Dépôt GitHub non configuré.' };
  const r = await fetch(repoUrl().replace('https://github.com/', 'https://api.github.com/repos/') + '/releases/latest', { headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'ghidra-drop' } });
  if (r.status === 404) return { ok: true, latest: app.getVersion(), update: false };
  if (!r.ok) return { ok: false, reason: 'GitHub a répondu ' + r.status };
  const j = await r.json();
  return { ok: true, latest: j.tag_name, update: newer(j.tag_name, app.getVersion()), url: j.html_url };
}

function environment() {
  const dir = G.findGhidra(app.getPath('userData'), cfg.ghidraDir);
  const version = dir ? G.ghidraVersion(dir) : '';
  const jv = G.findJava(cfg.javaHome);
  const need = G.requiredJava(version);
  const problems = [];
  if (!dir) problems.push('Ghidra n’est pas installé.');
  if (!jv.java) problems.push('Java est introuvable.');
  else if (jv.java.major < need) problems.push(`Java ${jv.java.major} détecté, Ghidra ${version || ''} demande Java ${need} ou plus.`);
  if (jv.java && !jv.javac) problems.push('Le JDK (javac) est requis pour le script d’export : installez openjdk-21-jdk.');
  return { tools: toolsStatus(app.getPath('userData')), ghidraDir: dir, ghidraVersion: version, java: jv.java, javac: jv.javac, javaNeeded: need, problems, ready: !!dir && !!jv.java && !problems.length };
}

/* ------------------------------------------------------------------ */
/*  Fenêtre & IPC                                                      */
/* ------------------------------------------------------------------ */
function createWindow() {
  win = new BrowserWindow({
    width: 1360, height: 880, minWidth: 1000, minHeight: 680,
    frame: false, backgroundColor: '#f7f7f5', title: 'Ghidra Drop',
    icon: path.join(__dirname, 'renderer', 'logo.png'),
    webPreferences: { preload: path.join(__dirname, 'preload.js'), contextIsolation: true, nodeIntegration: false, sandbox: false },
  });
  win.loadFile(path.join(__dirname, 'renderer', 'index.html'));
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', (e) => e.preventDefault());
}

const wrap = (fn) => async (_, ...a) => {
  try { return { ok: true, result: await fn(...a) }; } catch (e) { return { ok: false, error: e.message }; }
};

let installing = false;

function registerIpc() {
  ipcMain.handle('win:minimize', () => win.minimize());
  ipcMain.handle('win:maximize', () => (win.isMaximized() ? win.unmaximize() : win.maximize()));
  ipcMain.handle('win:close', () => win.close());

  ipcMain.handle('state', wrap(async () => ({
    config: { ...cfg, dataDir: app.getPath('userData') },
    env: environment(),
    jobs: jobs.list(),
    installing,
  })));

  ipcMain.handle('files:add', wrap((paths) => jobs.add((paths || []).filter((p) => typeof p === 'string' && path.isAbsolute(p)))));
  ipcMain.handle('files:pickDir', wrap(async () => {
    const r = await dialog.showOpenDialog(win, { title: 'Choisir un dossier de code (projet, application Electron…)', properties: ['openDirectory', 'multiSelections'] });
    return r.canceled ? [] : jobs.add(r.filePaths);
  }));
  ipcMain.handle('files:pick', wrap(async () => {
    const r = await dialog.showOpenDialog(win, { title: 'Choisir des logiciels ou du code à analyser', properties: ['openFile', 'multiSelections'] });
    return r.canceled ? [] : jobs.add(r.filePaths);
  }));

  ipcMain.handle('job:retry', wrap((id) => jobs.retry(id)));
  ipcMain.handle('job:cancel', wrap((id) => jobs.cancel(id)));
  ipcMain.handle('job:remove', wrap((id) => jobs.remove(id)));
  ipcMain.handle('job:clear', wrap(() => { jobs.clearFinished(); return true; }));
  ipcMain.handle('job:cancelAll', wrap(() => { jobs.cancelAll(); return true; }));
  ipcMain.handle('job:log', wrap((id) => jobs.readLog(id)));
  ipcMain.handle('job:functions', wrap((id) => jobs.functionList(id)));
  ipcMain.handle('job:code', wrap((id, i) => jobs.code(id, i)));
  ipcMain.handle('job:original', wrap((id, i) => jobs.original(id, i)));
  const target = (id) => { const j = jobs.mustGet(id); if (!fs.existsSync(j.path) || !fs.statSync(j.path).isFile()) throw new Error('Fichier introuvable.'); if (j.status === 'analyzing') throw new Error('Attendez la fin de l’analyse (ou arrêtez-la) avant de modifier le fichier.'); return j; };
  ipcMain.handle('edit:info', wrap((id) => { const j = jobs.mustGet(id); const s = fs.statSync(j.path); return { path: j.path, size: s.size, kind: j.det?.kind, arch: arch(j), ai: !!cfg.aiModel, backup: fs.existsSync(j.path + '.orig') || fs.existsSync(j.path + '.orig-entete') }; }));
  const arch = (j) => j.det?.arch === 'x86' && j.det?.bits === 64 ? 'x86-64' : j.det?.arch;
  const num = (v) => (v === '' || v == null ? null : /^0x/i.test(String(v)) ? parseInt(v, 16) : /^[0-9a-f]+$/i.test(String(v)) && /[a-f]/i.test(String(v)) ? parseInt(v, 16) : Number(v));
  ipcMain.handle('edit:code', wrap((id, q) => { const j = target(id); return AE.load(app.getPath('userData'), j.path, arch(j), { addr: q.addr ? parseInt(String(q.addr).replace(/^0x/i, ''), 16) : null, offset: q.offset ? num(q.offset) : null, length: Number(q.length) || 64, stopRet: !!q.stopRet }); }));
  ipcMain.handle('edit:asm', wrap((id, text, addr, size) => AE.assemble(app.getPath('userData'), arch(target(id)), text, Number(addr), Number(size))));
  ipcMain.handle('edit:readable', wrap((id, text) => AI.run({ file: cfg.aiModel, name: 'zone', code: text, lang: 'c', mode: 'readable', onToken: (t) => send('ai:token', { id, i: -1, t }), onNote: (n) => send('ai:note', n) })));
  ipcMain.handle('edit:aiedit', wrap(async (id, text, instruction, addr, size) => {
    const ud = app.getPath('userData'); const ar = arch(target(id));
    let ask = instruction, last = '';
    for (let k = 0; k < 2; k++) {
      let out = await AI.run({ file: cfg.aiModel, name: 'zone', code: text, lang: 'asm', mode: 'asmedit', extra: ask, onToken: (t) => send('ai:token', { id, i: -2, t }), onNote: (n) => send('ai:note', n) });
      out = out.replace(/^```\w*\n?|\n?```$/g, '').trim();
      try { await AE.assemble(ud, ar, out, Number(addr), Number(size)); return out; }
      catch (e) { last = e.message; ask = `${instruction}\n\nTa réponse précédente était invalide (${e.message}). Corrige-la.\n${out}`; }
    }
    throw new Error('L’IA n’a pas produit un code valide : ' + last + ' Modifiez le code à la main ou reformulez la demande.');
  }));
  ipcMain.handle('edit:aitext', wrap(async (id, key, instruction) => {
    const f = BP.ggufFields(target(id).path).find((x) => x.key === key && x.type === 'string');
    if (!f) throw new Error('Choisissez une clé de type texte.');
    const t = await AI.run({ file: cfg.aiModel, name: key, code: String(f.value), lang: 'txt', mode: 'edittext', extra: instruction, onNote: (n) => send('ai:note', n) });
    return t.replace(/^```\w*\n?|\n?```$/g, '').trim();
  }));
  ipcMain.handle('edit:airaw', wrap(async (text, instruction) => (await AI.run({ file: cfg.aiModel, name: 'texte', code: String(text), lang: 'txt', mode: 'edittext', extra: instruction, onNote: (n) => send('ai:note', n) })).replace(/^```\w*\n?|\n?```$/g, '').trim()));
  ipcMain.handle('edit:read', wrap((id, off, len) => BP.read(target(id).path, Number(off), Number(len) || 256)));
  ipcMain.handle('edit:addr', wrap((id, va) => { const o = BP.vaToOffset(target(id).path, Number(BigInt(String(va).startsWith('0x') ? va : '0x' + va))); if (o < 0) throw new Error('Adresse non convertible en décalage de fichier : saisissez un décalage.'); return o; }));
  ipcMain.handle('edit:write', wrap((id, off, hex) => BP.write(target(id).path, Number(off), hex)));
  ipcMain.handle('edit:search', wrap((id, q, mode) => BP.search(target(id).path, q, mode)));
  ipcMain.handle('edit:gguf', wrap((id) => BP.ggufFields(target(id).path)));
  ipcMain.handle('edit:ggufSave', wrap((id, ch) => BP.ggufEdit(target(id).path, ch)));
  ipcMain.handle('edit:restore', wrap((id) => BP.restore(target(id).path)));
  ipcMain.handle('ai:pick', wrap(async () => {
    const r = await dialog.showOpenDialog(win, { title: 'Choisir un modèle .gguf', properties: ['openFile'], filters: [{ name: 'Modèle GGUF', extensions: ['gguf'] }] });
    if (r.canceled) return cfg.aiModel;
    cfg.aiModel = r.filePaths[0]; saveCfg(); await AI.unload();
    return cfg.aiModel;
  }));
  ipcMain.handle('ai:clear', wrap(async () => { cfg.aiModel = ''; saveCfg(); await AI.unload(); return ''; }));
  ipcMain.handle('ai:run', wrap(async (id, i, mode) => {
    const f = jobs.functions(id)[i];
    if (!f) throw new Error('Fonction inconnue.');
    const text = await AI.run({ file: cfg.aiModel, name: f.name, code: f.code, lang: f.lang, mode, onToken: (t) => send('ai:token', { id, i, t }), onNote: (n) => send('ai:note', n) });
    return text;
  }));
  ipcMain.handle('ai:stop', () => { AI.stop(); return true; });
  ipcMain.handle('about:info', wrap(() => aboutInfo()));
  ipcMain.handle('update:check', wrap(() => checkUpdate()));
  ipcMain.handle('job:grep', wrap((id, q) => jobs.grep(id, q)));
  ipcMain.handle('job:folder', wrap(async (id) => {
    const p = jobs.outDir(jobs.mustGet(id).id);
    fs.mkdirSync(p, { recursive: true });
    await shell.openPath(p);
  }));
  ipcMain.handle('job:export', wrap(async (id) => {
    const j = jobs.mustGet(id);
    const src = path.join(jobs.outDir(id), 'decompiled.c');
    if (!fs.existsSync(src)) throw new Error('Rien à exporter pour cette analyse.');
    const native = j.det?.engine === 'ghidra';
    const r = await dialog.showSaveDialog(win, { title: 'Exporter le code', defaultPath: path.join(app.getPath('documents'), native ? `${j.name}.decompiled.c` : `${j.name}.source.txt`), filters: [{ name: 'Code', extensions: native ? ['c'] : ['txt'] }, { name: 'Tous', extensions: ['*'] }] });
    if (r.canceled || !r.filePath) return null;
    fs.copyFileSync(src, r.filePath);
    return r.filePath;
  }));
  ipcMain.handle('job:exportAll', wrap(async () => {
    const done = jobs.list().filter((j) => j.status === 'done');
    if (!done.length) throw new Error('Aucune analyse terminée à exporter.');
    const r = await dialog.showOpenDialog(win, { title: 'Dossier où exporter tous les résultats', properties: ['openDirectory', 'createDirectory'] });
    if (r.canceled) return null;
    for (const j of done) fs.copyFileSync(path.join(jobs.outDir(j.id), 'decompiled.c'), path.join(r.filePaths[0], `${j.name.replace(/[\\/]/g, '_')}.${j.det?.engine === 'ghidra' ? 'decompiled.c' : 'source.txt'}`));
    return { dir: r.filePaths[0], count: done.length };
  }));
  ipcMain.handle('job:reveal', wrap((id) => shell.showItemInFolder(jobs.mustGet(id).path)));

  ipcMain.handle('config:set', wrap((patch) => {
    if (patch.ghidraDir !== undefined) {
      if (patch.ghidraDir && !G.isGhidraDir(patch.ghidraDir)) {
        const sub = fs.existsSync(patch.ghidraDir) ? fs.readdirSync(patch.ghidraDir).map((n) => path.join(patch.ghidraDir, n)).find(G.isGhidraDir) : '';
        if (!sub) throw new Error('Ce dossier ne contient pas Ghidra (support/analyzeHeadless introuvable).');
        patch.ghidraDir = sub;
      }
      cfg.ghidraDir = patch.ghidraDir;
    }
    if (patch.javaHome !== undefined) cfg.javaHome = patch.javaHome;
    if (patch.concurrency) cfg.concurrency = Math.min(8, Math.max(1, Number(patch.concurrency)));
    if (patch.checkUpdates !== undefined) cfg.checkUpdates = !!patch.checkUpdates;
    if (patch.timeoutMin) cfg.timeoutMin = Math.max(1, Number(patch.timeoutMin));
    if (patch.funcTimeout) cfg.funcTimeout = Math.max(5, Number(patch.funcTimeout));
    saveCfg();
    jobs.pump();
    return { config: cfg, env: environment() };
  }));
  ipcMain.handle('dialog:dir', async (_, title) => {
    const r = await dialog.showOpenDialog(win, { title, properties: ['openDirectory'] });
    return r.canceled ? null : r.filePaths[0];
  });
  ipcMain.handle('ghidra:install', wrap(async () => {
    if (installing) throw new Error('Une installation est déjà en cours.');
    installing = true;
    try {
      const dir = await G.installGhidra(
        path.join(app.getPath('userData'), 'ghidra'),
        (pct, text) => send('install', { pct, text }),
        (line) => send('install', { line })
      );
      cfg.ghidraDir = dir;
      saveCfg();
      jobs.pump();
      return environment();
    } finally {
      installing = false;
    }
  }));
  /* ---- outils et plugins ---- */
  let toolBusy = '';
  const guarded = (id, fn) => async (...a) => {
    if (toolBusy) throw new Error(`« ${toolBusy} » est déjà en cours.`);
    toolBusy = id;
    try { return await fn(...a); } finally { toolBusy = ''; send('tool', { done: true }); }
  };
  const tctx = (id) => ({
    dataDir: app.getPath('userData'), cfg,
    progress: (pct, text) => send('tool', { id, pct, text }),
    log: (line) => send('tool', { id, line }),
  });
  const gdir = () => G.findGhidra(app.getPath('userData'), cfg.ghidraDir);
  ipcMain.handle('tools:list', wrap(() => ({ tools: M.listTools({ dataDir: app.getPath('userData'), cfg }), plugins: M.listPlugins(gdir()), busy: toolBusy })));
  ipcMain.handle('tools:install', wrap(async (id) => guarded(id, async () => {
    const r = await M.installTool(id, tctx(id));
    if (r.cfgChanged) saveCfg();
    jobs.pump();
    return environment();
  })()));
  ipcMain.handle('tools:remove', wrap(async (id) => {
    const r = M.removeTool(id, { dataDir: app.getPath('userData'), cfg });
    if (r.cfgChanged) saveCfg();
    return true;
  }));
  ipcMain.handle('plugins:zip', wrap(async () => guarded('plugin', async () => {
    const r = await dialog.showOpenDialog(win, { title: 'Choisir une extension Ghidra (.zip)', properties: ['openFile'], filters: [{ name: 'Extension Ghidra', extensions: ['zip'] }] });
    if (r.canceled) return null;
    return M.installPluginZip(gdir(), r.filePaths[0], tctx('plugin').log);
  })()));
  ipcMain.handle('plugins:url', wrap(async (url) => guarded('plugin', () => M.installPluginUrl(gdir(), String(url || '').trim(), tctx('plugin').log, tctx('plugin').progress))()));
  ipcMain.handle('plugins:bundled', wrap(async (file) => guarded('plugin', async () => {
    const g = gdir();
    if (!g || !String(file).startsWith(path.join(g, 'Extensions', 'Ghidra'))) throw new Error('Extension introuvable.');
    return M.installPluginZip(g, file, tctx('plugin').log);
  })()));
  ipcMain.handle('plugins:catalog', wrap(async (id) => guarded('plugin', () => M.installCatalog(gdir(), id, tctx('plugin').log, tctx('plugin').progress))()));
  ipcMain.handle('plugins:remove', wrap((dir) => M.removePlugin(gdir(), dir)));
  ipcMain.handle('open:external', (_, url) => { if (/^https:\/\//.test(url)) shell.openExternal(url); });
  ipcMain.handle('open:path', wrap((p) => shell.openPath(p)));
}

app.setName('ghidra-drop');
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) app.quit();
else {
  app.on('second-instance', (_e, argv) => {
    if (win) { if (win.isMinimized()) win.restore(); win.focus(); }
    const files = argv.slice(1).filter((a) => !a.startsWith('-') && path.isAbsolute(a) && fs.existsSync(a));
    if (files.length && jobs) jobs.add(files);
  });
  app.whenReady().then(() => {
    loadCfg();
    installScripts();
    engines.init({ dataDir: app.getPath('userData') });
    jobs = new Jobs({ dataDir: app.getPath('userData'), cfg: () => cfg, emit: send });
    registerIpc();
    createWindow();
    // fichiers passés en ligne de commande : ghidra-drop prog1 prog2
    const files = process.argv.slice(app.isPackaged ? 1 : 2).filter((a) => !a.startsWith('-') && path.isAbsolute(a) && fs.existsSync(a));
    if (files.length) win.webContents.once('did-finish-load', () => jobs.add(files));
  });
  app.on('window-all-closed', () => { jobs?.cancelAll(); app.quit(); });
  app.on('before-quit', () => jobs?.cancelAll());
}
