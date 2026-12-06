// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Extraction d'indicateurs (IOC) et de comportements suspects dans le code obtenu. Purement textuel, rien n'est exécuté.
const crypto = require('crypto');

const RX = {
  url: /\b(?:https?|ftp|wss?):\/\/[^\s'"<>\\)\]}]{4,200}/gi,
  ip: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
  email: /\b[A-Za-z0-9._%+-]{2,40}@[A-Za-z0-9.-]{2,60}\.[A-Za-z]{2,12}\b/g,
  btc: /\b(?:bc1[a-z0-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b/g,
  registry: /\b(?:HKEY_[A-Z_]+|HK(?:LM|CU|CR|U))\\[^\s'"]{3,120}/g,
  winpath: /\b[A-Za-z]:\\(?:[^\\\s'"<>|]{1,60}\\){1,6}[^\\\s'"<>|]{1,60}/g,
  secret: /\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,48}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9a-zA-Z]{24,}|-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----)/g,
};
// IP / domaines sans intérêt
const IGNORE_IP = /^(?:0\.|127\.|255\.|1\.0\.0\.|1\.1\.1\.1$|8\.8\.8\.8$)/;
const IGNORE_URL = /(?:w3\.org|schemas\.|xmlns|apache\.org\/licenses|gnu\.org|mozilla\.org|json-schema|example\.(?:com|org)|localhost|github\.com\/[^/]+\/[^/]+\/?$)/i;

// motifs de comportement : [identifiant, libellé, regex]
const BEHAVIOR = [
  ['exec', 'Exécution de commandes', /\b(?:os\.system|subprocess\.(?:Popen|call|run)|child_process|execSync|spawnSync|Runtime\.getRuntime\(\)\.exec|ShellExecute[AW]?|WinExec|CreateProcess[AW]?|popen|system\s*\()/],
  ['eval', 'Évaluation dynamique de code', /\b(?:eval\s*\(|new Function\s*\(|exec\s*\(compile|Function\s*\(\s*['"]return|assert\s*\(\s*\$_|create_function)/],
  ['inject', 'Injection / mémoire exécutable', /\b(?:VirtualAlloc(?:Ex)?|WriteProcessMemory|CreateRemoteThread|NtMapViewOfSection|SetThreadContext|QueueUserAPC|mprotect|ptrace)\b/],
  ['net', 'Réseau', /\b(?:WSAStartup|InternetOpen[AW]?|URLDownloadToFile[AW]?|WinHttp\w+|socket\s*\(|connect\s*\(|requests\.(?:get|post)|urllib|fetch\s*\(|XMLHttpRequest|net\.connect|http\.request|curl_exec|fsockopen|HttpURLConnection)/],
  ['persist', 'Persistance', /\b(?:CurrentVersion\\Run|schtasks|crontab|systemctl\s+enable|LaunchAgents|RegSetValueEx[AW]?|autostart|\.bashrc|Startup\\)/i],
  ['crypto', 'Chiffrement / rançongiciel', /\b(?:CryptEncrypt|AES|RC4|Fernet|chacha|ransom|\.encrypt\(|bcrypt|CryptAcquireContext)/i],
  ['antidebug', 'Anti-analyse', /\b(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|ptrace\(\s*PTRACE_TRACEME|VMware|VirtualBox|QEMU|SbieDll|vboxservice)/i],
  ['keylog', 'Capture clavier / écran', /\b(?:GetAsyncKeyState|SetWindowsHookEx[AW]?|GetKeyboardState|keylog|pynput|BitBlt|screenshot)/i],
  ['dl', 'Téléchargement + exécution', /(?:powershell[^\n]{0,80}(?:DownloadString|DownloadFile|IEX|Invoke-Expression)|certutil[^\n]{0,40}-urlcache|bitsadmin|wget\s[^\n]{0,80}\|\s*(?:ba)?sh|curl\s[^\n]{0,80}\|\s*(?:ba)?sh)/i],
  ['fs', 'Fichiers sensibles', /(?:\/etc\/(?:passwd|shadow)|\.ssh\/|id_rsa|Login Data|wallet\.dat|\.aws\/credentials|Cookies)/i],
];

const uniq = (arr, max) => [...new Set(arr)].slice(0, max);

/** entries : [{ name, code }] → { urls, ips, emails, ... , behaviors:[{id,label,hits:[{file,count}]}], score } */
function extract(entries) {
  const found = { urls: new Set(), ips: new Set(), emails: new Set(), btc: new Set(), registry: new Set(), paths: new Set(), secrets: new Set() };
  const beh = new Map();
  let budget = 40 * 1024 * 1024;
  for (const e of entries) {
    if (!e.code || budget <= 0) continue;
    const t = e.code.length > 4 * 1024 * 1024 ? e.code.slice(0, 4 * 1024 * 1024) : e.code;
    budget -= t.length;
    for (const m of t.match(RX.url) || []) if (!IGNORE_URL.test(m)) found.urls.add(m.replace(/[.,;]+$/, ''));
    for (const m of t.match(RX.ip) || []) if (!IGNORE_IP.test(m)) found.ips.add(m);
    for (const m of t.match(RX.email) || []) if (!/\.(png|jpg|gif|svg|js|css)$/i.test(m)) found.emails.add(m);
    for (const m of t.match(RX.btc) || []) if (/[0-9]/.test(m) && /[A-Za-z]/.test(m)) found.btc.add(m);
    for (const m of t.match(RX.registry) || []) found.registry.add(m);
    for (const m of t.match(RX.winpath) || []) found.paths.add(m);
    for (const m of t.match(RX.secret) || []) found.secrets.add(m.slice(0, 80));
    for (const [id, label, rx] of BEHAVIOR) {
      const g = new RegExp(rx.source, rx.flags.includes('g') ? rx.flags : rx.flags + 'g');
      const n = (t.match(g) || []).length;
      if (n) { if (!beh.has(id)) beh.set(id, { id, label, hits: [] }); beh.get(id).hits.push({ file: e.name, count: n }); }
    }
  }
  const behaviors = [...beh.values()].map((b) => ({ ...b, hits: b.hits.sort((a, c) => c.count - a.count).slice(0, 8), total: b.hits.reduce((s, h) => s + h.count, 0) }));
  const weights = { inject: 3, dl: 3, persist: 2, antidebug: 2, keylog: 2, crypto: 1, eval: 1, exec: 1, net: 0.5, fs: 1.5 };
  const sc = behaviors.reduce((s, b) => s + (weights[b.id] || 1), 0) + found.secrets.size * 2;
  const verdict = sc >= 9 ? 'très suspect' : sc >= 5 ? 'suspect' : sc >= 2 ? 'à surveiller' : 'rien de notable';
  return {
    urls: uniq(found.urls, 60), ips: uniq(found.ips, 40), emails: uniq(found.emails, 30), btc: uniq(found.btc, 10),
    registry: uniq(found.registry, 30), paths: uniq(found.paths, 30), secrets: uniq(found.secrets, 20),
    behaviors, score: Math.round(sc * 10) / 10, verdict,
  };
}

const hashes = (buf) => ({ md5: crypto.createHash('md5').update(buf).digest('hex'), sha1: crypto.createHash('sha1').update(buf).digest('hex'), sha256: crypto.createHash('sha256').update(buf).digest('hex') });

module.exports = { extract, hashes };
