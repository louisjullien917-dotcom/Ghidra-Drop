'use strict';
const { contextBridge, ipcRenderer, webUtils } = require('electron');

const invoke = (ch, ...a) => ipcRenderer.invoke(ch, ...a);
const on = (ch) => (cb) => {
  const h = (_, d) => cb(d);
  ipcRenderer.on(ch, h);
  return () => ipcRenderer.removeListener(ch, h);
};

contextBridge.exposeInMainWorld('api', {
  win: { minimize: () => invoke('win:minimize'), maximize: () => invoke('win:maximize'), close: () => invoke('win:close') },
  state: () => invoke('state'),
  // chemins réels des fichiers glissés dans la fenêtre
  pathsOf: (files) => Array.from(files || []).map((f) => webUtils.getPathForFile(f)).filter(Boolean),
  addFiles: (paths) => invoke('files:add', paths),
  pickFiles: () => invoke('files:pick'),
  retry: (id) => invoke('job:retry', id),
  cancel: (id) => invoke('job:cancel', id),
  remove: (id) => invoke('job:remove', id),
  clearFinished: () => invoke('job:clear'),
  cancelAll: () => invoke('job:cancelAll'),
  log: (id) => invoke('job:log', id),
  functions: (id) => invoke('job:functions', id),
  code: (id, i) => invoke('job:code', id, i),
  grep: (id, q) => invoke('job:grep', id, q),
  openFolder: (id) => invoke('job:folder', id),
  reveal: (id) => invoke('job:reveal', id),
  exportOne: (id) => invoke('job:export', id),
  exportAll: () => invoke('job:exportAll'),
  setConfig: (p) => invoke('config:set', p),
  pickDir: (title) => invoke('dialog:dir', title),
  installGhidra: () => invoke('ghidra:install'),
  openExternal: (u) => invoke('open:external', u),
  openPath: (p) => invoke('open:path', p),
  onJob: on('job'),
  onRemoved: on('removed'),
  onLog: on('log'),
  onInstall: on('install'),
});
