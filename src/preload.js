// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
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
  pickDirs: () => invoke('files:pickDir'),
  retry: (id) => invoke('job:retry', id),
  cancel: (id) => invoke('job:cancel', id),
  remove: (id) => invoke('job:remove', id),
  clearFinished: () => invoke('job:clear'),
  cancelAll: () => invoke('job:cancelAll'),
  log: (id) => invoke('job:log', id),
  functions: (id) => invoke('job:functions', id),
  code: (id, i) => invoke('job:code', id, i),
  original: (id, i) => invoke('job:original', id, i),
  grep: (id, q) => invoke('job:grep', id, q),
  openFolder: (id) => invoke('job:folder', id),
  reveal: (id) => invoke('job:reveal', id),
  exportOne: (id) => invoke('job:export', id),
  exportAll: () => invoke('job:exportAll'),
  setConfig: (p) => invoke('config:set', p),
  pickDir: (title) => invoke('dialog:dir', title),
  installGhidra: () => invoke('ghidra:install'),
  tools: () => invoke('tools:list'),
  installTool: (id) => invoke('tools:install', id),
  removeTool: (id) => invoke('tools:remove', id),
  pluginZip: () => invoke('plugins:zip'),
  pluginUrl: (u) => invoke('plugins:url', u),
  pluginBundled: (f) => invoke('plugins:bundled', f),
  pluginCatalog: (id) => invoke('plugins:catalog', id),
  pluginRemove: (d) => invoke('plugins:remove', d),
  onTool: on('tool'),
  editInfo: (id) => invoke('edit:info', id),
  editCode: (id, q) => invoke('edit:code', id, q),
  editAsm: (id, t, a, s) => invoke('edit:asm', id, t, a, s),
  editReadable: (id, t) => invoke('edit:readable', id, t),
  editAiEdit: (id, t, i, a, s) => invoke('edit:aiedit', id, t, i, a, s),
  editAiText: (id, k, i) => invoke('edit:aitext', id, k, i),
  editAiRaw: (t, i) => invoke('edit:airaw', t, i),
  editRead: (id, o, n) => invoke('edit:read', id, o, n),
  editAddr: (id, a) => invoke('edit:addr', id, a),
  editWrite: (id, o, h) => invoke('edit:write', id, o, h),
  editSearch: (id, q, m) => invoke('edit:search', id, q, m),
  editGguf: (id) => invoke('edit:gguf', id),
  editGgufSave: (id, c) => invoke('edit:ggufSave', id, c),
  editRestore: (id) => invoke('edit:restore', id),
  aiPick: () => invoke('ai:pick'),
  aiClear: () => invoke('ai:clear'),
  aiRun: (id, i, mode) => invoke('ai:run', id, i, mode),
  aiStop: () => invoke('ai:stop'),
  onAiToken: on('ai:token'),
  onAiNote: on('ai:note'),
  about: () => invoke('about:info'),
  checkUpdate: () => invoke('update:check'),
  openExternal: (u) => invoke('open:external', u),
  openPath: (p) => invoke('open:path', p),
  onJob: on('job'),
  onRemoved: on('removed'),
  onLog: on('log'),
  onInstall: on('install'),
});
