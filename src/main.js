'use strict';
const { app, BrowserWindow, ipcMain, dialog, shell } = require('electron');
const path = require('path');
const fs = require('fs');
const { Jobs } = require('./jobs');
const { toolsStatus } = require('./engines');
const G = require('./ghidra');
const M = require('./manager');
const engines = require('./engines');

/* ------------------------------------------------------------------ */
/*  Configuration                                                      */
/* ------------------------------------------------------------------ */
const cfgFile = () => path.join(app.getPath('userData'), 'config.json');
let cfg = { ghidraDir: '', javaHome: '', concurrency: 2, timeoutMin: 15, funcTimeout: 60, deobfuscate: true };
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
    if (patch.deobfuscate !== undefined) cfg.deobfuscate = !!patch.deobfuscate;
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
