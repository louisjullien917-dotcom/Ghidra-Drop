// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
// `api` est exposé par preload.js (contextBridge) comme variable globale

const state = { jobs: new Map(), sel: null, env: null, config: null, fns: [], fnJob: null, filter: 'main', matches: null, shown: 300, cur: -1, logText: '' };

/* ---------------- utilitaires ---------------- */
function toast(msg, err) {
  const t = document.createElement('div');
  t.className = 'toast' + (err ? ' err' : '');
  t.textContent = msg;
  $('#toasts').appendChild(t);
  setTimeout(() => t.remove(), err ? 6000 : 3500);
}
async function call(p) {
  const r = await p;
  if (!r.ok) { toast(r.error, true); throw new Error(r.error); }
  return r.result;
}
const safe = (p) => call(p).catch(() => null);
const fmtSize = (n) => (n < 1024 ? `${n} o` : n < 1048576 ? `${(n / 1024).toFixed(1)} Ko` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} Mo` : `${(n / 1073741824).toFixed(2)} Go`);
const fmtDur = (ms) => { const s = Math.round(ms / 1000); return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`; };
function confirmBox(title, text) {
  return new Promise((res) => {
    $('#modal-title').textContent = title;
    $('#modal-text').textContent = text;
    const m = $('#modal');
    m.classList.add('show');
    const done = (v) => { m.classList.remove('show'); $('#modal-ok').onclick = $('#modal-cancel').onclick = null; res(v); };
    $('#modal-ok').onclick = () => done(true);
    $('#modal-cancel').onclick = () => done(false);
  });
}

const STATUS = {
  queued: { label: 'En attente', tile: 't-queued', badge: 'b-gold', icon: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>' },
  analyzing: { label: 'Analyse', tile: 't-analyzing', badge: 'b-blue', icon: '<path d="M21 12a9 9 0 1 1-3-6.7"/><path d="M21 4v5h-5"/>' },
  done: { label: 'Décompilé', tile: 't-done', badge: 'b-green', icon: '<path d="M5 12l5 5L20 7"/>' },
  error: { label: 'Erreur', tile: 't-error', badge: 'b-pink', icon: '<circle cx="12" cy="12" r="9"/><path d="M12 8v5M12 16.5v.5"/>' },
  unsupported: { label: 'Non géré', tile: 't-unsupported', badge: 'b-copper', icon: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>' },
  cancelled: { label: 'Annulé', tile: 't-cancelled', badge: 'b-copper', icon: '<path d="M6 6l12 12M18 6L6 18"/>' },
};

/* ---------------- navigation ---------------- */
function goto(page) {
  $$('.nav-btn').forEach((b) => b.classList.toggle('active', b.dataset.page === page));
  $$('.page').forEach((p) => p.classList.toggle('active', p.id === 'page-' + page));
  if (page === 'settings') renderSettings();
  if (page === 'tools') loadTools();
}
$$('.nav-btn').forEach((b) => (b.onclick = () => goto(b.dataset.page)));
$$('[data-goto]').forEach((b) => (b.onclick = () => goto(b.dataset.goto)));

$('#win-close').onclick = () => api.win.close();
$('#win-min').onclick = () => api.win.minimize();
$('#win-max').onclick = () => api.win.maximize();

/* ---------------- rendu global ---------------- */
let raf = 0;
function schedule() {
  if (raf) return;
  raf = requestAnimationFrame(() => { raf = 0; render(); });
}

function render() {
  const jobs = [...state.jobs.values()].sort((a, b) => a.addedAt - b.addedAt || a.id.localeCompare(b.id));
  renderHero(jobs);
  renderChip();
  renderBanner();
  renderTiles(jobs);
  renderDetail();
}

function renderHero(jobs) {
  $('#hero-num').textContent = jobs.length;
  $('#hero-unit').textContent = jobs.length > 1 ? 'éléments' : 'élément';
  const c = (s) => jobs.filter((j) => j.status === s).length;
  const run = c('analyzing'), wait = c('queued'), done = c('done'), bad = c('error');
  $('#hero-state').textContent = run || wait ? `${run} en cours${wait ? ` · ${wait} en attente` : ''}` : jobs.length ? 'Tout est traité' : 'Prêt';
  $('#hero-count').textContent = `${done} décompilé${done > 1 ? 's' : ''}${bad ? ` · ${bad} erreur${bad > 1 ? 's' : ''}` : ''}`;
  const work = jobs.filter((j) => ['queued', 'analyzing', 'done'].includes(j.status));
  const pct = work.length ? work.reduce((a, j) => a + (j.status === 'done' ? 1 : j.pct || 0), 0) / work.length : 0;
  $('#hero-bar').style.width = `${Math.round(pct * 100)}%`;
}

function renderChip() {
  const e = state.env;
  if (!e) return;
  $('#chip-dot').className = 'dot-c ' + (e.ready ? 'ok' : 'bad');
  $('#chip-text').textContent = e.ready ? `Ghidra ${e.ghidraVersion || ''} · prêt` : e.ghidraDir ? 'Ghidra : à corriger' : 'Ghidra manquant';
}

function renderBanner() {
  const e = state.env;
  const b = $('#banner');
  if (!e || e.ready) { b.hidden = true; return; }
  b.hidden = false;
  $('#banner-title').textContent = e.ghidraDir ? 'Ghidra n’est pas prêt' : 'Ghidra n’est pas installé';
  // Ghidra n'est nécessaire que pour les programmes natifs : le reste (JS, Java, source…) marche sans
  $('#banner-text').textContent = e.problems.join(' ') + (e.ghidraDir ? '' : ' Téléchargez-le en un clic ou indiquez son dossier dans Réglages.') + ' (Nécessaire seulement pour les programmes natifs C / C++ ; le code JavaScript, Java, Python et les sources fonctionnent déjà.)';
  $('#banner-install').hidden = !!e.ghidraDir;
}

function tileHtml(j) {
  const s = STATUS[j.status];
  const det = j.det || {};
  const sub = j.status === 'analyzing' || j.status === 'queued' ? j.step : j.status === 'done' ? `${j.stats?.decompiled ?? 0} fonctions · ${fmtDur(j.durationMs || 0)}` : j.status === 'error' ? (j.error || 'Erreur').slice(0, 70) : (j.error || s.label).slice(0, 70);
  const val = det.arch ? `${esc(det.arch)}${det.bits ? ' · ' + det.bits + ' bits' : ''}` : esc(det.format || '—');
  return `<button class="tile ${s.tile}${state.sel === j.id ? ' sel' : ''}" data-id="${j.id}">
    <div class="tile-head"><span title="${esc(j.name)}">${esc(j.name)}</span><svg viewBox="0 0 24 24">${s.icon}</svg></div>
    <div class="tile-val">${val}</div>
    <div class="tile-sub">${esc(det.format || '')} · ${fmtSize(j.size)}<br>${esc(sub)}</div>
    <div class="tile-bar"><div style="width:${Math.round((j.status === 'done' ? 1 : j.pct || 0) * 100)}%"></div></div>
  </button>`;
}

function renderTiles(jobs) {
  $('#toolbar').hidden = !jobs.length;
  $('#list-count').textContent = jobs.length ? `${jobs.length} au total` : '';
  $('#tiles').innerHTML = jobs.map(tileHtml).join('');
  $$('#tiles .tile').forEach((t) => (t.onclick = () => select(t.dataset.id)));
}

/* ---------------- détail ---------------- */
function select(id) {
  if (state.sel === id) return;
  state.sel = id;
  state.cur = -1;
  state.fnJob = null;
  state.fns = [];
  state.matches = null;
  $('#fn-search').value = '';
  $('#code').innerHTML = '';
  $('#code-title').textContent = 'Choisissez une fonction';
  state.logText = '';
  $('#d-log').textContent = '';
  api.log(id).then((r) => { if (r.ok && state.sel === id) { state.logText = r.result; paintLog(); } });
  render();
  $('#detail').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function paintLog() {
  const el = $('#d-log');
  const atEnd = el.scrollTop + el.clientHeight >= el.scrollHeight - 30;
  const lines = state.logText.split('\n').filter((l) => l && !l.startsWith('@@'));
  el.innerHTML = lines.slice(-400).map((l) => `<div class="${/ERROR|Exception|failed|Unable/i.test(l) ? 'err' : ''}">${esc(l)}</div>`).join('');
  if (atEnd) el.scrollTop = el.scrollHeight;
}

function renderDetail() {
  const j = state.jobs.get(state.sel);
  $('#detail').hidden = !j;
  if (!j) return;
  const s = STATUS[j.status];
  const det = j.det || {};
  $('#d-name').textContent = j.name;
  $('#d-format').textContent = det.format || '—';
  $('#d-arch').textContent = [det.arch, det.bits ? det.bits + ' bits' : '', det.endian].filter(Boolean).join(' · ') || 'Architecture inconnue';
  $('#d-path').textContent = j.path;
  const badge = $('#d-badge');
  badge.className = 'badge ' + s.badge;
  badge.textContent = s.label;
  $('#d-step').textContent = j.step || s.label;
  const pct = j.status === 'done' ? 1 : j.pct || 0;
  $('#d-pct').textContent = j.status === 'analyzing' || j.status === 'done' ? `${Math.round(pct * 100)} %` : '';
  $('#d-bar').style.width = `${Math.round(pct * 100)}%`;

  const alert = $('#d-alert');
  const msg = j.status === 'error' || j.status === 'unsupported' ? j.error || det.reason : det.note;
  alert.hidden = !msg;
  alert.textContent = msg || '';
  alert.className = 'alert' + (j.status === 'error' ? ' err' : '');

  const facts = [['Taille', fmtSize(j.size)], ['Type', det.type || '—']];
  if (j.meta && j.stats?.unit !== 'fichiers') {
    facts.push(['Langage Ghidra', j.meta.language], ['Compilateur', j.meta.compiler], ['Base d’image', j.meta.imageBase]);
  }
  const files = j.stats?.unit === 'fichiers';
  if (j.stats && files) facts.push(['Fichiers', j.stats.total]);
  else if (j.stats) facts.push(['Fonctions', `${j.stats.decompiled} décompilées / ${j.stats.total}`], ['Importées', j.stats.external], ['Échecs', j.stats.failed]);
  if (j.stats && j.stats.obfuscated) facts.push(['Obfusqué', `${j.stats.obfuscated} fichier(s), ${j.stats.deobfuscated} désobfusqué(s)`]);
  if (j.meta?.language && files) facts.push(['Langage', j.meta.language]);
  if (j.durationMs) facts.push(['Durée', fmtDur(j.durationMs)]);
  if (j.sha256) facts.push(['SHA-256', j.sha256.slice(0, 16) + '…']);
  $('#d-facts').innerHTML = facts.map(([k, v]) => `<dt>${esc(k)}</dt><dd${k === 'SHA-256' ? ' class="mono"' : ''}>${esc(v)}</dd>`).join('');

  renderIoc(j);
  $('#d-export').disabled = j.status !== 'done';
  $('#d-folder').disabled = !(j.status === 'done' || j.status === 'error');
  $('#d-retry').hidden = !(det.supported && ['error', 'cancelled', 'done'].includes(j.status));
  $('#d-cancel').hidden = !['queued', 'analyzing'].includes(j.status);
  $('#d-fncount').textContent = j.stats ? `${j.stats.total} ${files ? 'fichiers' : 'fonctions'}` : '—';
  $('#d-codetitle').textContent = files ? 'Code' : 'Code décompilé';
  $('#fn-filters').hidden = files;
  $('#fn-search').placeholder = files ? 'Chercher un fichier ou du texte dans le code…' : 'Chercher une fonction, une adresse ou du texte dans le code…';

  if (j.status === 'done' && state.fnJob !== j.id) loadFunctions(j.id);
  if (j.status !== 'done' && state.fnJob === j.id) {
    state.fnJob = null; state.fns = []; paintFns();
  }
  if (j.status !== 'done' && !state.fns.length) {
    $('#fn-list').innerHTML = `<div class="fn-empty">${j.status === 'analyzing' || j.status === 'queued' ? 'Les fonctions apparaîtront ici quand l’analyse sera terminée.' : 'Aucun résultat pour ce logiciel.'}</div>`;
  }
}

async function loadFunctions(id) {
  state.fnJob = id;
  $('#fn-list').innerHTML = '<div class="fn-empty">Chargement…</div>';
  const r = await api.functions(id);
  if (state.sel !== id) return;
  if (!r.ok) { toast(r.error, true); return; }
  state.fns = r.result;
  state.shown = 300;
  paintFns();
  const first = state.fns.find((f) => !f.ext && !f.thunk && /^(main|entry|_start|WinMain|DllMain|package\.json|main\.js|index\.js)$/i.test(f.name)) || state.fns.find((f) => !f.ext && !f.thunk);
  if (first) openFn(first.i);
}

function visibleFns() {
  let list = state.fns;
  const isFiles = state.jobs.get(state.sel)?.stats?.unit === 'fichiers';
  if (isFiles) { /* tous les fichiers */ }
  else if (state.filter === 'main') list = list.filter((f) => !f.ext && !f.thunk);
  else if (state.filter === 'ext') list = list.filter((f) => f.ext || f.thunk);
  if (state.matches) { const set = new Set(state.matches); list = list.filter((f) => set.has(f.i)); }
  return list;
}

function paintFns() {
  const el = $('#fn-list');
  const list = visibleFns();
  if (!list.length) { el.innerHTML = `<div class="fn-empty">${state.fns.length ? 'Aucune fonction ne correspond.' : ''}</div>`; return; }
  const part = list.slice(0, state.shown);
  el.innerHTML =
    part.map((f) => `<button class="fn${f.i === state.cur ? ' sel' : ''}" data-i="${f.i}"><div class="fn-name">${esc(f.name)}${f.obf ? '<span class="obf-dot" title="Code obfusqué">●</span>' : ''}</div><div class="fn-meta"><span>${esc(f.addr)}</span><span>${f.ext ? 'importée' : f.ok ? fmtSize(f.size) : 'échec'}</span></div></button>`).join('') +
    (list.length > part.length ? `<button class="fn" id="fn-more"><div class="fn-name">Afficher plus… (${list.length - part.length})</div></button>` : '');
  $$('.fn[data-i]', el).forEach((b) => (b.onclick = () => openFn(Number(b.dataset.i))));
  const more = $('#fn-more');
  if (more) more.onclick = () => { state.shown += 400; paintFns(); };
}

async function openFn(i) {
  if (typeof exitEdit === 'function' && editing) exitEdit();
  const id = state.sel;
  state.cur = i;
  $$('.fn', $('#fn-list')).forEach((b) => b.classList.toggle('sel', Number(b.dataset.i) === i));
  const f = state.fns[i];
  $('#code-title').textContent = `${f.name} @ ${f.addr}`;
  const r = await api.code(id, i);
  if (state.sel !== id || state.cur !== i) return;
  if (!r.ok) { toast(r.error, true); return; }
  $('#code').innerHTML = highlight(r.result, f.lang);
  $('#code').scrollTop = 0;
  $('#code').dataset.raw = r.result;
  state.showOrig = false;
  const ob = $('#code-obf'), ob2 = $('#code-orig');
  if (f.obf) {
    ob.hidden = false;
    ob.classList.toggle('ok', !!f.obf.changed);
    ob.textContent = f.obf.changed ? 'Désobfusqué' : 'Obfusqué (non décodé)';
    ob.title = (f.obf.techniques || []).join(', ');
  } else ob.hidden = true;
  ob2.hidden = !f.hasOrig;
  ob2.textContent = 'Voir l’original';
}
$('#code-orig').onclick = async () => {
  const id = state.sel, i = state.cur, f = state.fns[i];
  if (!f) return;
  state.showOrig = !state.showOrig;
  const r = await api[state.showOrig ? 'original' : 'code'](id, i);
  if (!r.ok) { toast(r.error, true); return; }
  $('#code').innerHTML = highlight(r.result, f.lang);
  $('#code').dataset.raw = r.result;
  $('#code-orig').textContent = state.showOrig ? 'Voir le code désobfusqué' : 'Voir l’original';
};

$$('#fn-filters button').forEach((b) => (b.onclick = () => {
  state.filter = b.dataset.f;
  $$('#fn-filters button').forEach((x) => x.classList.toggle('active', x === b));
  state.shown = 300;
  paintFns();
}));

let searchTimer = 0;
$('#fn-search').oninput = (e) => {
  clearTimeout(searchTimer);
  const q = e.target.value.trim();
  searchTimer = setTimeout(async () => {
    if (!q) { state.matches = null; }
    else {
      const r = await api.grep(state.sel, q);
      state.matches = r.ok ? r.result : [];
      if (state.matches && state.matches.length) state.filter = 'all', $$('#fn-filters button').forEach((x) => x.classList.toggle('active', x.dataset.f === 'all'));
    }
    state.shown = 300;
    paintFns();
  }, 200);
};

$('#code-copy').onclick = async () => {
  const raw = $('#code').dataset.raw;
  if (!raw) return;
  try { await navigator.clipboard.writeText(raw); toast('Code copié.'); } catch { toast('Copie impossible.', true); }
};

/* ---------------- coloration syntaxique C ---------------- */
const KW = new Set(('if else while for do switch case default break continue return goto sizeof struct union enum typedef static extern const volatile inline unsigned signed ' +
  'function var let const class new this typeof instanceof import export from async await try catch finally throw yield of in delete null undefined true false NULL nullptr ' +
  'public private protected final abstract interface implements extends package synchronized throws namespace using template typename virtual override ' +
  'def lambda pass with as is not and or elif None True False self fn mut impl pub use mod match').split(' '));
const TY = /^(u?int\d*_t|undefined\d*|byte|word|dword|qword|uint|ulong|ulonglong|longlong|ushort|uchar|char|short|int|long|float|double|void|bool|code|size_t|wchar_t|BOOL|DWORD|HANDLE|LPVOID)$/;
const VAR = /^(local_|param_|[a-z]{1,3}Var\d|DAT_|PTR_|LAB_|s_|u_|[a-z]Stack_)/;
const TOKEN_C = /(\/\*[\s\S]*?\*\/|\/\/[^\n]*)|("(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|\b(0x[0-9a-fA-F]+[uUlL]*|\d+[uUlL]*)\b|\b([A-Za-z_]\w*)\b(\s*\()?/g;
const TOKEN_HASH = new RegExp(TOKEN_C.source.replace('(\\/\\*[\\s\\S]*?\\*\\/|\\/\\/[^\\n]*)', '(#[^\\n]*)'), 'g');
const HASH_LANGS = new Set(['py', 'rb', 'sh', 'bash', 'zsh', 'pl', 'r', 'yml', 'yaml', 'toml', 'ini', 'cfg', 'mk', 'cmake', 'ps1', 'gd', 'nim']);
function highlight(src, lang) {
  const TOKEN = HASH_LANGS.has(lang) ? TOKEN_HASH : TOKEN_C;
  let out = '';
  let last = 0;
  let m;
  TOKEN.lastIndex = 0;
  while ((m = TOKEN.exec(src))) {
    out += esc(src.slice(last, m.index));
    last = TOKEN.lastIndex;
    if (m[1]) out += `<span class="c-cm">${esc(m[1])}</span>`;
    else if (m[2]) out += `<span class="c-str">${esc(m[2])}</span>`;
    else if (m[3]) out += `<span class="c-num">${esc(m[3])}</span>`;
    else {
      const id = m[4];
      const call = m[5] || '';
      if (KW.has(id)) out += `<span class="c-kw">${id}</span>${esc(call)}`;
      else if (TY.test(id)) out += `<span class="c-ty">${id}</span>${esc(call)}`;
      else if (call) out += `<span class="c-fn">${esc(id)}</span>${esc(call)}`;
      else if (VAR.test(id)) out += `<span class="c-var">${esc(id)}</span>`;
      else out += esc(id);
    }
  }
  return out + esc(src.slice(last));
}

/* ---------------- indicateurs ---------------- */
function renderIoc(j) {
  const ioc = j.status === 'done' && j.meta && j.meta.iocs;
  const card = $('#d-ioc-card');
  const any = ioc && (ioc.urls.length || ioc.ips.length || ioc.emails.length || ioc.btc.length || ioc.registry.length || ioc.secrets.length || ioc.paths.length || ioc.behaviors.length);
  card.hidden = !any;
  if (!any) return;
  const v = $('#d-ioc-verdict');
  v.textContent = ioc.verdict;
  v.className = 'badge ' + (ioc.score >= 9 ? 'b-red' : ioc.score >= 5 ? 'b-amber' : 'b-grey');
  const list = (title, arr) => (arr.length ? `<details><summary>${esc(title)} <b>${arr.length}</b></summary><ul class="ioc">${arr.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></details>` : '');
  const beh = ioc.behaviors.length ? `<details open><summary>Comportements <b>${ioc.behaviors.length}</b></summary><ul class="ioc">${ioc.behaviors.map((b) => `<li>${esc(b.label)} <span class="muted">× ${b.total} (${esc(b.hits.slice(0, 3).map((h) => h.file).join(', '))})</span></li>`).join('')}</ul></details>` : '';
  $('#d-ioc').innerHTML = beh + list('URL', ioc.urls) + list('Adresses IP', ioc.ips) + list('E-mails', ioc.emails) + list('Clés / secrets', ioc.secrets) + list('Portefeuilles', ioc.btc) + list('Registre', ioc.registry) + list('Chemins Windows', ioc.paths);
  $('#d-ioc-copy').onclick = () => { navigator.clipboard.writeText(JSON.stringify(ioc, null, 2)).then(() => toast('Indicateurs copiés.')); };
}

/* ---------------- actions détail ---------------- */
const cur = () => state.jobs.get(state.sel);
$('#d-export').onclick = async () => { const p = await safe(api.exportOne(state.sel)); if (p) toast(`Exporté : ${p}`); };
$('#d-retry').onclick = () => safe(api.retry(state.sel));
$('#d-cancel').onclick = () => safe(api.cancel(state.sel));
$('#d-folder').onclick = () => safe(api.openFolder(state.sel));
$('#d-reveal').onclick = () => safe(api.reveal(state.sel));
$('#d-remove').onclick = () => safe(api.remove(state.sel));
$('#btn-export-all').onclick = async () => { const r = await safe(api.exportAll()); if (r) toast(`${r.count} fichier(s) exporté(s) dans ${r.dir}`); };
$('#btn-cancel-all').onclick = async () => { if (await confirmBox('Tout arrêter ?', 'Les analyses en cours et en attente seront annulées.')) safe(api.cancelAll()); };
$('#btn-clear').onclick = async () => { if (await confirmBox('Vider la liste ?', 'Les logiciels terminés, en erreur ou non gérés sont retirés (leurs fichiers d’origine ne sont pas touchés).')) safe(api.clearFinished()); };

/* ---------------- ajout de fichiers ---------------- */
async function addPaths(paths) {
  if (!paths.length) return;
  const r = await safe(api.addFiles(paths));
  if (r) {
    r.forEach((j) => state.jobs.set(j.id, j));
    if (r.length) select(r[0].id);
    const bad = r.filter((j) => j.status === 'unsupported').length;
    toast(`${r.length} fichier(s) ajouté(s)${bad ? ` · ${bad} non géré(s)` : ''}`);
    schedule();
  }
}
$('#pick-btn').onclick = (e) => { e.stopPropagation(); safe(api.pickFiles()).then((r) => { if (r) { r.forEach((j) => state.jobs.set(j.id, j)); if (r.length) select(r[0].id); schedule(); } }); };
$('#pickdir-btn').onclick = (e) => { e.stopPropagation(); safe(api.pickDirs()).then((r) => { if (r) { r.forEach((j) => state.jobs.set(j.id, j)); if (r.length) select(r[0].id); schedule(); } }); };
$('#drop-card').onclick = () => $('#pick-btn').click();

let dragDepth = 0;
const hasFiles = (e) => e.dataTransfer && [...e.dataTransfer.types].includes('Files');
window.addEventListener('dragenter', (e) => { if (!hasFiles(e)) return; e.preventDefault(); dragDepth++; $('#drop-zone').classList.add('show'); });
window.addEventListener('dragover', (e) => { if (hasFiles(e)) e.preventDefault(); });
window.addEventListener('dragleave', (e) => { if (!hasFiles(e)) return; dragDepth = Math.max(0, dragDepth - 1); if (!dragDepth) $('#drop-zone').classList.remove('show'); });
window.addEventListener('drop', (e) => {
  e.preventDefault();
  dragDepth = 0;
  $('#drop-zone').classList.remove('show');
  if (!hasFiles(e)) return;
  goto('analyses');
  addPaths(api.pathsOf(e.dataTransfer.files));
});

/* ---------------- réglages ---------------- */
let aboutInfo = null;
async function loadAbout() {
  const r = await api.about();
  if (!r.ok) return;
  aboutInfo = r.result;
  $('#ab-version').textContent = `Ghidra Drop ${aboutInfo.version} · Electron ${aboutInfo.electron} · licence ${aboutInfo.license}`;
  const dis = !aboutInfo.repo;
  for (const id of ['#ab-star', '#ab-bug', '#ab-share', '#ab-update']) $(id).disabled = dis;
  if (dis) $('#ab-update-msg').textContent = 'Liens GitHub disponibles une fois le dépôt publié (package.json › repository).';
}
async function checkUpdates(silent) {
  const r = await api.checkUpdate();
  const msg = $('#ab-update-msg');
  if (!r.ok || !r.result.ok) { if (!silent) msg.textContent = 'Vérification impossible : ' + ((r.result && r.result.reason) || r.error || 'réseau'); return; }
  const u = r.result;
  if (u.update) { msg.innerHTML = `Nouvelle version <b>${esc(u.latest)}</b> disponible.`; toast(`Mise à jour ${u.latest} disponible (Réglages › À propos).`); msg.onclick = () => api.openExternal(u.url); msg.style.cursor = 'pointer'; }
  else if (!silent) msg.textContent = 'Vous avez la dernière version.';
}
$('#ab-star').onclick = () => aboutInfo && api.openExternal(aboutInfo.repo);
$('#ab-bug').onclick = () => aboutInfo && api.openExternal(aboutInfo.repo + '/issues/new/choose');
$('#ab-share').onclick = () => { if (!aboutInfo) return; const text = 'Ghidra Drop : déposez un logiciel, il est décompilé et désobfusqué automatiquement (Ghidra, Java, Android, .NET, PyInstaller, Electron…)'; navigator.clipboard.writeText(`${text} ${aboutInfo.repo}`).then(() => toast('Texte de partage copié.')); };
$('#ab-update').onclick = () => checkUpdates(false);
$('#s-updates').onchange = (e) => saveConfig({ checkUpdates: e.target.checked });
loadAbout().then(() => setTimeout(() => { if (state.config && state.config.checkUpdates !== false && aboutInfo && aboutInfo.repo) checkUpdates(true); }, 4000));

function renderSettings() {
  const e = state.env, c = state.config;
  if (!e || !c) return;
  if (document.activeElement?.id !== 's-ghidra') $('#s-ghidra').value = c.ghidraDir || '';
  $('#s-ghidra').placeholder = e.ghidraDir || 'Détecté automatiquement';
  $('#s-ghidra-info').textContent = e.ghidraDir ? `Détecté : ${e.ghidraDir}${e.ghidraVersion ? ' (version ' + e.ghidraVersion + ')' : ''}` : 'Aucune installation de Ghidra trouvée.';
  $('#s-install').textContent = e.ghidraDir ? 'Télécharger une autre version' : 'Télécharger Ghidra';
  $('#s-conc').value = c.concurrency;
  $('#s-updates').checked = c.checkUpdates !== false;
  $('#s-conc-v').textContent = c.concurrency;
  $('#s-timeout').value = c.timeoutMin;
  $('#s-func').value = c.funcTimeout;
  $('#s-java').textContent = e.java ? `${e.java.line} — Ghidra demande Java ${e.javaNeeded}+` : 'Java introuvable. Installez : sudo apt install openjdk-21-jdk';
  const t = e.tools || {};
  $('#s-tools').textContent = `CFR (Java) : ${t.cfr ? 'installé' : 'téléchargé au 1er usage'} · jadx (Android) : ${t.jadx ? 'installé' : 'téléchargé au 1er usage'} · ILSpy (.NET) : ${t.ilspy ? 'installé' : 'absent'} · python3 : ${t.python ? 'ok' : 'absent'}`;
  $('#s-javac').textContent = e.javac ? `javac ${e.javac.major} trouvé` : 'javac introuvable : le JDK complet est nécessaire (sudo apt install openjdk-21-jdk).';
  if (document.activeElement?.id !== 's-javahome') $('#s-javahome').value = c.javaHome || '';
  $('#s-data').textContent = c.dataDir;
}
$('#s-conc').oninput = (e) => ($('#s-conc-v').textContent = e.target.value);
$('#s-ghidra-btn').onclick = async () => { const d = await api.pickDir('Dossier de Ghidra (celui qui contient « support »)'); if (d) $('#s-ghidra').value = d; };
$('#s-javahome-btn').onclick = async () => { const d = await api.pickDir('Dossier JAVA_HOME'); if (d) $('#s-javahome').value = d; };
async function saveConfig(patch) {
  const r = await safe(api.setConfig(patch));
  if (r) { state.config = { ...state.config, ...r.config }; state.env = r.env; toast('Réglages enregistrés.'); render(); renderSettings(); }
}
$('#s-save-ghidra').onclick = () => saveConfig({ ghidraDir: $('#s-ghidra').value.trim(), javaHome: $('#s-javahome').value.trim() });
$('#s-save').onclick = () => saveConfig({ concurrency: $('#s-conc').value, timeoutMin: $('#s-timeout').value, funcTimeout: $('#s-func').value, javaHome: $('#s-javahome').value.trim() });
$('#s-open-data').onclick = () => safe(api.openPath(state.config.dataDir));

let installing = false;
async function installGhidra() {
  if (installing) return;
  installing = true;
  $('#s-install').disabled = $('#banner-install').disabled = true;
  $('#s-inst-bar-wrap').hidden = $('#s-inst-text').hidden = false;
  try {
    const env = await call(api.installGhidra());
    state.env = env;
    toast('Ghidra est installé.');
  } catch {} finally {
    installing = false;
    $('#s-install').disabled = $('#banner-install').disabled = false;
    $('#banner-install').textContent = 'Installer Ghidra';
    $('#s-inst-bar-wrap').hidden = $('#s-inst-text').hidden = true;
    const s = await api.state();
    if (s.ok) { state.env = s.result.env; state.config = s.result.config; }
    render(); renderSettings();
  }
}
$('#s-install').onclick = installGhidra;
$('#banner-install').onclick = () => { goto('tools'); runTool('ghidra'); };
api.onInstall((d) => {
  if (d.text !== undefined) {
    $('#s-inst-bar').style.width = `${Math.round(d.pct * 100)}%`;
    $('#s-inst-text').textContent = d.text;
    $('#banner-install').textContent = `${Math.round(d.pct * 100)} %`;
  }
});

/* ---------------- outils & plugins ---------------- */
let toolsBusy = false;
async function loadTools() {
  const r = await api.tools();
  if (!r.ok) return toast(r.error, true);
  const { tools, plugins } = r.result;
  const row = (t) => `<div class="row"><div><div class="row-title">${esc(t.name)} <span class="badge ${t.installed ? 'b-green' : 'b-grey'}">${t.bundled ? 'Inclus' : t.installed ? 'Installé' : 'Absent'}</span></div><div class="row-sub">${esc(t.desc)}</div></div><div class="row-meta">${esc(t.detail || '')}</div><div class="row-end">${t.removable ? `<button class="mini-btn red" data-rm="${t.id}">Retirer</button>` : ''}${t.bundled ? '' : `<button class="mini-btn" data-inst="${t.id}"${t.blocked ? ' disabled title="Prérequis manquant"' : ''}>${t.installed ? (t.id === 'ghidra' ? 'Mettre à jour' : 'Réinstaller') : 'Installer'}</button>`}</div></div>`;
  $('#t-dec').innerHTML = tools.filter((t) => t.group === 'dec').map(row).join('');
  $('#t-sys').innerHTML = tools.filter((t) => t.group === 'sys').map(row).join('');
  $$('[data-inst]').forEach((b) => (b.onclick = () => runTool(b.dataset.inst)));
  $$('[data-rm]').forEach((b) => (b.onclick = async () => { if (await confirmBox('Retirer cet outil ?', 'Les fichiers téléchargés par l’application seront supprimés.')) { await safe(api.removeTool(b.dataset.rm)); await refreshEnv(); loadTools(); } }));

  const g = tools.find((t) => t.id === 'ghidra');
  $('#t-plug-info').textContent = g.installed ? (plugins.writable ? `${plugins.installed.length} installé(s)` : 'dossier Ghidra non modifiable') : 'installez Ghidra d’abord';
  const prow = (title, sub, meta, btns) => `<div class="row"><div><div class="row-title">${esc(title)}</div><div class="row-sub">${esc(sub)}</div></div><div class="row-meta">${esc(meta)}</div><div class="row-end">${btns}</div></div>`;
  let html = '';
  if (plugins.installed.length) {
    html += '<div class="plug-group">Installés</div>' + plugins.installed.map((p) => prow(p.name, p.description || '', p.version ? 'version ' + p.version : '', `<button class="mini-btn red" data-prm="${esc(p.dir)}">Retirer</button>`)).join('');
  }
  const bund = plugins.bundled.filter((b) => !b.installed);
  if (bund.length) html += '<div class="plug-group">Fournis avec Ghidra</div>' + bund.map((b) => prow(b.name, 'Extension officielle incluse dans Ghidra.', '', `<button class="mini-btn" data-pb="${esc(b.file)}">Activer</button>`)).join('');
  html += '<div class="plug-group">Catalogue</div>' + plugins.catalog.map((c) => prow(c.name, c.desc, 'github.com/' + c.repo, `<button class="mini-btn" data-pc="${c.id}">Installer</button>`)).join('');
  $('#t-plug').innerHTML = html;
  const dis = !g.installed;
  $$('#t-plug .mini-btn:not(.red)').forEach((b) => (b.disabled = dis));
  $('#p-zip').disabled = $('#p-url-btn').disabled = dis;
  $$('[data-prm]').forEach((b) => (b.onclick = async () => { await safe(api.pluginRemove(b.dataset.prm)); loadTools(); }));
  $$('[data-pb]').forEach((b) => (b.onclick = () => runPlugin(() => api.pluginBundled(b.dataset.pb))));
  $$('[data-pc]').forEach((b) => (b.onclick = () => runPlugin(() => api.pluginCatalog(b.dataset.pc))));
}
async function refreshEnv() {
  const s = await api.state();
  if (s.ok) { state.env = s.result.env; state.config = s.result.config; render(); }
}
function toolStart(text) {
  toolsBusy = true;
  $('#t-progress').hidden = false;
  $('#t-log').textContent = '';
  $('#t-step').textContent = text;
  $('#t-bar').style.width = '3%';
  $('#t-pct').textContent = '';
  $$('#page-tools button').forEach((b) => (b.dataset.was = b.disabled ? '1' : '', (b.disabled = true)));
}
function toolEnd() {
  toolsBusy = false;
  $$('#page-tools button').forEach((b) => { if (b.dataset.was !== '1') b.disabled = false; });
}
async function runTool(id) {
  if (toolsBusy) return;
  toolStart('Installation…');
  const r = await api.installTool(id);
  toolEnd();
  if (!r.ok) { toast(r.error, true); $('#t-step').textContent = 'Échec : ' + r.error; }
  else { toast('Installation terminée.'); $('#t-bar').style.width = '100%'; $('#t-step').textContent = 'Terminé'; }
  await refreshEnv();
  loadTools();
}
async function runPlugin(fn) {
  if (toolsBusy) return;
  toolStart('Installation du plugin…');
  const r = await fn();
  toolEnd();
  if (!r.ok) { toast(r.error, true); $('#t-step').textContent = 'Échec : ' + r.error; }
  else if (r.result !== null) { toast('Plugin installé.'); $('#t-bar').style.width = '100%'; $('#t-step').textContent = 'Terminé'; }
  else $('#t-progress').hidden = true;
  loadTools();
}
$('#t-refresh').onclick = loadTools;
$('#p-zip').onclick = () => runPlugin(() => api.pluginZip());
$('#p-url-btn').onclick = () => { const u = $('#p-url').value.trim(); if (u) runPlugin(() => api.pluginUrl(u)); else toast('Collez une adresse https://', true); };
$('#chip-ghidra').onclick = () => goto('tools');
api.onTool((d) => {
  if (d.text !== undefined) { $('#t-step').textContent = d.text; $('#t-bar').style.width = `${Math.round((d.pct || 0) * 100)}%`; $('#t-pct').textContent = `${Math.round((d.pct || 0) * 100)} %`; }
  if (d.line) { const el = $('#t-log'); el.textContent += d.line + '\n'; el.scrollTop = el.scrollHeight; }
});

/* ---------------- événements du processus principal ---------------- */
api.onJob((j) => { state.jobs.set(j.id, j); if (!state.sel) select(j.id); else schedule(); });
api.onRemoved((id) => { state.jobs.delete(id); if (state.sel === id) { state.sel = null; state.fnJob = null; state.fns = []; } schedule(); });
api.onLog(({ id, line }) => {
  if (id !== state.sel) return;
  state.logText += '\n' + line;
  if (state.logText.length > 200000) state.logText = state.logText.slice(-150000);
  paintLogSoon();
});
let logTimer = 0;
function paintLogSoon() { if (!logTimer) logTimer = setTimeout(() => { logTimer = 0; paintLog(); }, 150); }

/* ---------------- démarrage ---------------- */
(async () => {
  const r = await api.state();
  if (!r.ok) { toast(r.error, true); return; }
  state.env = r.result.env;
  state.config = r.result.config;
  r.result.jobs.forEach((j) => state.jobs.set(j.id, j));
  const newest = [...state.jobs.values()].sort((a, b) => b.addedAt - a.addedAt)[0];
  render();
  if (newest) { state.sel = null; select(newest.id); window.scrollTo(0, 0); $('main').scrollTop = 0; }
})();


/* ---------------- IA locale (.gguf) ---------------- */
let aiBusy = false;
$$('[data-ai]').forEach((b) => (b.onclick = async () => {
  if (aiBusy) return;
  const id = state.sel, i = state.cur;
  if (i == null || !state.fns[i]) { toast('Choisissez d’abord une fonction.', true); return; }
  aiBusy = true;
  const out = $('#ai-out');
  $('#ai-wrap').hidden = false; out.textContent = ''; out.dataset.raw = '';
  $('#ai-stop').hidden = false; $$('[data-ai]').forEach((x) => (x.disabled = true));
  const r = await api.aiRun(id, i, b.dataset.ai);
  aiBusy = false; $('#ai-stop').hidden = true; $('#ai-note').textContent = ''; $$('[data-ai]').forEach((x) => (x.disabled = false));
  if (!r.ok) { out.textContent = r.error; toast(r.error, true); return; }
  out.dataset.raw = r.result;
  out.textContent = r.result.replace(/^```\w*\n?|\n?```$/g, '');
}));
api.onAiToken((d) => {
  if (!aiBusy || d.id !== state.sel || d.i !== state.cur) return;
  const out = $('#ai-out'); out.textContent += d.t; out.scrollTop = out.scrollHeight;
});
api.onAiNote((n) => { $('#ai-note').textContent = n; });
$('#ai-stop').onclick = () => api.aiStop();
$('#ai-close').onclick = () => { $('#ai-wrap').hidden = true; };
$('#ai-copy').onclick = async () => { try { await navigator.clipboard.writeText($('#ai-out').textContent); toast('Copié.'); } catch { toast('Copie impossible.', true); } };
$('#s-ai-btn').onclick = async () => { const r = await api.aiPick(); if (r.ok) $('#s-ai').value = r.result || ''; else toast(r.error, true); };
$('#s-ai-clear').onclick = async () => { const r = await api.aiClear(); if (r.ok) $('#s-ai').value = ''; };
api.state().then((r) => { if (r.ok && r.result.config) $('#s-ai').value = r.result.config.aiModel || ''; });

/* ---------------- Modifier directement dans le volet de code ---------------- */
let editing = false;
const edst = { id: null, kind: '', arch: '', mode: '', key: '', zone: null, fields: [], orig: '' };
const edMsg = (t, err) => { const m = $('#ed-msg'); m.textContent = t || ''; m.style.color = err ? '#b3261e' : ''; };
function exitEdit() {
  editing = false;
  $('#ed-area').hidden = true; $('#ed-bar').hidden = true; $('#code').hidden = false; $('#code-edit').textContent = 'Modifier'; $('#code-edit').classList.remove('on'); edMsg('');
}
$('#code-edit').onclick = async () => {
  if (editing) { exitEdit(); return; }
  const id = state.sel, f = state.fns[state.cur];
  if (!id || !f) { toast('Choisissez d’abord un élément dans la liste.', true); return; }
  const info = await api.editInfo(id); if (!info.ok) { toast(info.error, true); return; }
  Object.assign(edst, { id, kind: info.result.kind, arch: info.result.arch, zone: null, orig: '' });
  $('#ed-restore').disabled = !info.result.backup;
  const area = $('#ed-area');
  if (edst.kind === 'gguf') {
    const key = /^Modèle de discussion/.test(f.name) ? 'tokenizer.chat_template' : f.name === 'Description' ? 'general.description' : '';
    if (f.name === 'Métadonnées') edst.mode = 'meta';
    else if (key) { edst.mode = 'text'; edst.key = key; }
    else { toast('Ce résumé est calculé. Modifiez « Métadonnées », « Modèle de discussion » ou « Description ».', true); return; }
    const fl = await api.editGguf(id); if (!fl.ok) { toast(fl.error, true); return; }
    edst.fields = fl.result;
    area.value = (await api.code(id, state.cur)).result;
  } else if (['elf', 'pe', 'macho'].includes(edst.kind)) {
    edst.mode = 'asm';
    const addr = String(f.addr || '').replace(/^0x/i, '').replace(/^0+(?=.)/, '');
    if (!/^[0-9a-f]+$/i.test(addr)) { toast('Cette entrée n’a pas d’adresse : choisissez une fonction.', true); return; }
    edMsg('Désassemblage… (la première fois, l’assembleur s’installe : Internet requis)'); area.value = '';
    const r = await api.editCode(id, { addr, length: 1024, stopRet: true });
    if (!r.ok) { toast(r.error, true); edMsg(r.error, true); return; }
    edst.zone = r.result; area.value = r.result.text; edMsg(`Zone : ${r.result.size} octets, ré-assemblée à la même place (complétée par des NOP).`);
  } else { toast('Ce type de fichier ne se modifie pas ici : exécutables (exe, dll, ELF) et modèles .gguf.', true); return; }
  edst.orig = area.value; editing = true;
  $('#code').hidden = true; area.hidden = false; $('#ed-bar').hidden = false; $('#code-edit').textContent = 'Fermer l’édition'; $('#code-edit').classList.add('on');
  $('#ed-check').hidden = edst.mode !== 'asm'; $('#ed-ask').placeholder = edst.mode === 'asm' ? 'Demandez en français : « fais que la fonction renvoie toujours 1 »' : 'Demandez en français : « réponds toujours en pirate »';
  area.focus();
};
async function edCheck() {
  const r = await api.editAsm(edst.id, $('#ed-area').value, edst.zone.addr, edst.zone.size);
  if (!r.ok) { edMsg(r.error, true); return null; }
  edMsg(`Code valide : ${r.result.used} octets sur ${r.result.size}` + (r.result.padded ? ` (+${r.result.padded} NOP)` : '')); return r.result;
}
$('#ed-check').onclick = () => edCheck();
$('#ed-apply').onclick = async () => {
  const area = $('#ed-area');
  if (edst.mode === 'asm') {
    const a = await edCheck(); if (!a) return;
    if (!(await confirmBox('Enregistrer dans le fichier ?', 'Le code modifié remplace la fonction dans le fichier (original conservé en .orig).'))) return;
    const w = await api.editWrite(edst.id, edst.zone.offset, a.hex); if (!w.ok) { edMsg(w.error, true); return; }
    toast('Fichier modifié.');
  } else {
    const changes = {};
    if (edst.mode === 'text') { if (area.value !== edst.orig) changes[edst.key] = area.value; }
    else {
      for (const line of area.value.split('\n')) {
        const m = /^([^\s=]+) = (.*)$/.exec(line); if (!m) continue;
        const fld = edst.fields.find((x) => x.key === m[1]); if (!fld) continue;
        let v = m[2];
        if (fld.type === 'string') { if (/…"?$/.test(v) && String(fld.value).length > 2000) continue; try { v = JSON.parse(v); } catch { continue; } }
        if (String(v) !== String(fld.value)) changes[m[1]] = v;
      }
    }
    if (!Object.keys(changes).length) { edMsg('Aucune modification.', true); return; }
    if (!(await confirmBox('Enregistrer dans le modèle ?', `${Object.keys(changes).length} valeur(s) seront écrites dans le fichier .gguf (original conservé en .orig). Les poids ne sont pas touchés.`))) return;
    const r = await api.editGgufSave(edst.id, changes); if (!r.ok) { edMsg(r.error, true); return; }
    toast('Modèle modifié.');
  }
  $('#ed-restore').disabled = false; edMsg('Enregistré. Mise à jour de l’affichage…'); exitEdit(); api.retry(edst.id);
};
$('#ed-cancel').onclick = exitEdit;
$('#ed-restore').onclick = async () => {
  if (!(await confirmBox('Restaurer l’original ?', 'Le fichier reprendra son contenu d’avant vos modifications.'))) return;
  const r = await api.editRestore(edst.id); if (!r.ok) { edMsg(r.error, true); return; }
  toast('Original restauré.'); exitEdit(); api.retry(edst.id);
};
$('#ed-aibtn').onclick = async () => {
  const ask = $('#ed-ask').value.trim(); if (!ask) { edMsg('Écrivez ce que vous voulez changer.', true); return; }
  edMsg('L’IA travaille…'); $('#ed-aibtn').disabled = true;
  const area = $('#ed-area');
  const r = edst.mode === 'asm' ? await api.editAiEdit(edst.id, area.value, ask, edst.zone.addr, edst.zone.size) : await api.editAiRaw(area.value, ask);
  $('#ed-aibtn').disabled = false;
  if (!r.ok) { edMsg(r.error, true); return; }
  area.value = r.result; edMsg('Proposition de l’IA affichée : relisez-la, puis « Enregistrer dans le fichier ».');
  if (edst.mode === 'asm') edCheck();
};
