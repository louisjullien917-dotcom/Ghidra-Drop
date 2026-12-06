// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Désobfuscation statique de JavaScript (Babel). Lancé comme processus séparé :
//   ELECTRON_RUN_AS_NODE=1 electron worker.js <entrée.json>
// Entrée : [{ i, name, code }]. Sortie (stdout) : une ligne JSON par fichier { i, code, changed, steps, error }.
// Le code analysé n'est JAMAIS exécuté ici : seules les petites fonctions de décodage de chaînes sont
// évaluées, dans un sous-processus isolé (voir runSandbox).
const fs = require('fs');
const { spawn } = require('child_process');
const parser = require('@babel/parser');
const traverse = require('@babel/traverse').default;
const generate = require('@babel/generator').default;
const t = require('@babel/types');

/* ------------------------------------------------------------------ */
/*  Bac à sable pour évaluer le décodeur de chaînes                    */
/* ------------------------------------------------------------------ */
const SANDBOX_SRC = `
const chunks = [];
process.stdin.on('data', (d) => chunks.push(d)).on('end', () => {
  let out;
  try {
    const input = JSON.parse(Buffer.concat(chunks).toString());
    const vm = require('vm');
    const ctx = vm.createContext(Object.create(null), { codeGeneration: { strings: true, wasm: false } });
    vm.runInContext(input.code, ctx, { timeout: 6000 });
    ctx.__calls = JSON.stringify(input.calls);
    out = vm.runInContext('(function(){var calls=JSON.parse(__calls);return JSON.stringify(calls.map(function(c){try{var f=this[c[0]];var v=f.apply(null,c[1]);return typeof v==="string"?{ok:1,v:v}:{ok:0}}catch(e){return {ok:0}}},this))}).call(this)', ctx, { timeout: 8000 });
  } catch (e) { out = JSON.stringify({ error: String(e && e.message || e) }); }
  process.stdout.write(out);
});
`;

let sandboxMode = null; // null = pas testé, false = indisponible, sinon { prefix: [...] }

function spawnSandbox(prefix, input, timeoutMs) {
  return new Promise((resolve) => {
    const args = [...prefix, process.execPath, '--permission', '--max-old-space-size=256', '-e', SANDBOX_SRC];
    const cmd = args.shift();
    const child = spawn(cmd, args, { env: { ELECTRON_RUN_AS_NODE: '1', PATH: '/usr/bin:/bin' }, stdio: ['pipe', 'pipe', 'ignore'], detached: true });
    let out = '';
    const timer = setTimeout(() => { try { process.kill(-child.pid, 'SIGKILL'); } catch {} }, timeoutMs);
    child.stdout.on('data', (d) => { out += d; if (out.length > 50 * 1024 * 1024) { try { process.kill(-child.pid, 'SIGKILL'); } catch {} } });
    child.on('error', () => { clearTimeout(timer); resolve(null); });
    child.on('close', () => { clearTimeout(timer); try { resolve(JSON.parse(out)); } catch { resolve(null); } });
    child.stdin.on('error', () => {});
    child.stdin.end(JSON.stringify(input));
  });
}

async function runSandbox(code, calls) {
  if (sandboxMode === null) {
    // on préfère un espace réseau vide (unshare) en plus du mode « permission » de Node
    const probe = { code: 'var f=function(a){return "ok"+a}', calls: [['f', [1]]] };
    sandboxMode = false;
    for (const prefix of [['unshare', '-rn'], []]) {
      const r = await spawnSandbox(prefix, probe, 8000);
      if (Array.isArray(r) && r[0] && r[0].ok) { sandboxMode = { prefix }; break; }
    }
  }
  if (!sandboxMode) return null; // pas de bac à sable sûr : on n'évalue rien
  return spawnSandbox(sandboxMode.prefix, { code, calls }, 20000);
}

/* ------------------------------------------------------------------ */
/*  Utilitaires AST                                                    */
/* ------------------------------------------------------------------ */
const parse = (code) => {
  const opts = { allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true, errorRecovery: true, allowImportExportEverywhere: true, allowSuperOutsideMethod: true, allowUndeclaredExports: true };
  try { return parser.parse(code, { ...opts, sourceType: 'script' }); } catch { return parser.parse(code, { ...opts, sourceType: 'module' }); }
};

const isLit = (n) => t.isStringLiteral(n) || t.isNumericLiteral(n) || t.isBooleanLiteral(n) || t.isNullLiteral(n);
const litValue = (n) => (t.isNullLiteral(n) ? null : n.value);
const isNegNum = (n) => t.isUnaryExpression(n, { operator: '-' }) && t.isNumericLiteral(n.argument);
const argValue = (n) => (isNegNum(n) ? -n.argument.value : t.isStringLiteral(n) || t.isNumericLiteral(n) ? n.value : undefined);

function fromValue(v) {
  if (typeof v === 'string') return t.stringLiteral(v);
  if (typeof v === 'number') {
    if (Number.isNaN(v)) return t.identifier('NaN');
    if (!Number.isFinite(v)) return v > 0 ? t.identifier('Infinity') : t.unaryExpression('-', t.identifier('Infinity'));
    return v < 0 || Object.is(v, -0) ? t.unaryExpression('-', t.numericLiteral(-v)) : t.numericLiteral(v);
  }
  if (typeof v === 'boolean') return t.booleanLiteral(v);
  if (v === null) return t.nullLiteral();
  return null;
}

/** Évalue statiquement une expression faite uniquement de littéraux. Renvoie { v } ou null. */
function staticEval(n) {
  if (isLit(n)) return { v: litValue(n) };
  if (t.isIdentifier(n, { name: 'undefined' })) return { v: undefined };
  if (t.isTemplateLiteral(n) && n.expressions.length === 0) return { v: n.quasis.map((q) => q.value.cooked).join('') };
  if (t.isArrayExpression(n) && n.elements.length === 0) return { v: [] };
  if (t.isObjectExpression(n) && n.properties.length === 0) return { v: {} };
  if (t.isUnaryExpression(n)) {
    if (n.operator === 'void') return staticEval(n.argument) ? { v: undefined } : null;
    const a = staticEval(n.argument);
    if (!a) return null;
    switch (n.operator) {
      case '!': return { v: !a.v };
      case '-': return typeof a.v === 'number' || typeof a.v === 'string' || typeof a.v === 'boolean' ? { v: -a.v } : null;
      case '+': return Array.isArray(a.v) || typeof a.v !== 'object' ? { v: +a.v } : null;
      case '~': return typeof a.v === 'number' ? { v: ~a.v } : null;
      case 'typeof': return { v: typeof a.v };
      default: return null;
    }
  }
  if (t.isBinaryExpression(n)) {
    const l = staticEval(n.left), r = staticEval(n.right);
    if (!l || !r) return null;
    const a = l.v, b = r.v;
    const prim = (x) => x === null || ['string', 'number', 'boolean', 'undefined'].includes(typeof x) || (Array.isArray(x) && x.length === 0);
    if (!prim(a) || !prim(b)) return null;
    try {
      switch (n.operator) {
        case '+': return { v: a + b };
        case '-': return { v: a - b };
        case '*': return { v: a * b };
        case '/': return { v: a / b };
        case '%': return { v: a % b };
        case '**': return { v: a ** b };
        case '<<': return { v: a << b };
        case '>>': return { v: a >> b };
        case '>>>': return { v: a >>> b };
        case '&': return { v: a & b };
        case '|': return { v: a | b };
        case '^': return { v: a ^ b };
        case '==': return { v: a == b }; // eslint-disable-line eqeqeq
        case '!=': return { v: a != b }; // eslint-disable-line eqeqeq
        case '===': return { v: a === b };
        case '!==': return { v: a !== b };
        case '<': return { v: a < b };
        case '>': return { v: a > b };
        case '<=': return { v: a <= b };
        case '>=': return { v: a >= b };
        default: return null;
      }
    } catch { return null; }
  }
  if (t.isCallExpression(n) && t.isMemberExpression(n.callee) && !n.callee.computed) {
    // String.fromCharCode(...), atob('...'), etc. avec arguments littéraux
    const args = n.arguments.map(staticEval);
    if (args.some((x) => !x)) return null;
    const vals = args.map((x) => x.v);
    if (t.isIdentifier(n.callee.object, { name: 'String' }) && n.callee.property.name === 'fromCharCode' && vals.every((x) => typeof x === 'number')) return { v: String.fromCharCode(...vals) };
  }
  if (t.isCallExpression(n) && t.isIdentifier(n.callee)) {
    const args = n.arguments.map(staticEval);
    if (args.some((x) => !x) || args.length !== 1 || typeof args[0].v !== 'string') return null;
    const s = args[0].v;
    try {
      if (n.callee.name === 'atob') return { v: Buffer.from(s, 'base64').toString('latin1') };
      if (n.callee.name === 'unescape') return { v: unescape(s) };
      if (n.callee.name === 'decodeURIComponent') return { v: decodeURIComponent(s) };
    } catch { return null; }
  }
  return null;
}

/* ------------------------------------------------------------------ */
/*  Passes                                                             */
/* ------------------------------------------------------------------ */
function passFold(ast, stats) {
  let n = 0;
  traverse(ast, {
    'BinaryExpression|UnaryExpression|CallExpression|TemplateLiteral': { exit(path) {
      const node = path.node;
      if (t.isUnaryExpression(node) && t.isNumericLiteral(node.argument) && node.operator === '-') return; // -1 reste -1
      if (t.isCallExpression(node) && !(t.isMemberExpression(node.callee) || t.isIdentifier(node.callee))) return;
      if (t.isCallExpression(node) && t.isIdentifier(node.callee) && path.scope.hasBinding(node.callee.name)) return;
      const r = staticEval(node);
      if (!r) return;
      const lit = fromValue(r.v);
      if (lit) { path.replaceWith(lit); n++; }
    } },
    ConditionalExpression: { exit(path) {
      const r = staticEval(path.node.test);
      if (r) { path.replaceWith(r.v ? path.node.consequent : path.node.alternate); n++; }
    } },
    LogicalExpression: { exit(path) {
      const l = staticEval(path.node.left);
      if (!l) return;
      const op = path.node.operator;
      if (op === '&&') path.replaceWith(l.v ? path.node.right : path.node.left);
      else if (op === '||') path.replaceWith(l.v ? path.node.left : path.node.right);
      else return;
      n++;
    } },
    IfStatement: { exit(path) {
      const r = staticEval(path.node.test);
      if (!r) return;
      const take = r.v ? path.node.consequent : path.node.alternate;
      if (!take) path.remove();
      else path.replaceWithMultiple(t.isBlockStatement(take) ? take.body : [take]);
      n++;
    } },
  });
  stats.folded = (stats.folded || 0) + n;
  return n;
}

/** `var x = 'lit'` (jamais réassignée) : on remplace les usages par le littéral. */
function passInlineConsts(ast, stats) {
  let n = 0;
  traverse(ast, {
    VariableDeclarator(path) {
      const id = path.node.id, init = path.node.init;
      if (!t.isIdentifier(id) || !init || !(t.isStringLiteral(init) || t.isNumericLiteral(init) || t.isBooleanLiteral(init))) return;
      const b = path.scope.getBinding(id.name);
      if (!b || !b.constant || b.referencePaths.length === 0) return;
      for (const ref of b.referencePaths) {
        if (ref.parentPath.isUpdateExpression() || (ref.parentPath.isAssignmentExpression() && ref.parentPath.node.left === ref.node)) return;
      }
      for (const ref of b.referencePaths) { ref.replaceWith(fromValue(init.value)); n++; }
    },
  });
  stats.inlined = (stats.inlined || 0) + n;
  return n;
}

/** `var o = { a: 'x', b: 12 }; o.a` / `o['b']` : proxy d'objet de littéraux. */
function passObjectProxies(ast, stats) {
  let n = 0;
  traverse(ast, {
    VariableDeclarator(path) {
      const id = path.node.id, init = path.node.init;
      if (!t.isIdentifier(id) || !t.isObjectExpression(init) || !init.properties.length) return;
      const map = new Map();
      for (const p of init.properties) {
        if (!t.isObjectProperty(p) || p.computed) return;
        const k = t.isIdentifier(p.key) ? p.key.name : t.isStringLiteral(p.key) ? p.key.value : null;
        if (k === null || !(t.isStringLiteral(p.value) || t.isNumericLiteral(p.value))) return;
        map.set(k, p.value);
      }
      const b = path.scope.getBinding(id.name);
      if (!b || !b.constant) return;
      for (const ref of b.referencePaths) {
        const m = ref.parentPath;
        if (!m.isMemberExpression() || m.node.object !== ref.node) return;
        const k = !m.node.computed && t.isIdentifier(m.node.property) ? m.node.property.name : t.isStringLiteral(m.node.property) ? m.node.property.value : null;
        if (k === null || !map.has(k)) return;
        if (m.parentPath.isAssignmentExpression() && m.parentPath.node.left === m.node) return;
        if (m.parentPath.isUpdateExpression() || m.parentPath.isCallExpression({ callee: m.node })) return;
      }
      for (const ref of b.referencePaths) {
        const m = ref.parentPath;
        const k = !m.node.computed ? m.node.property.name : m.node.property.value;
        m.replaceWith(t.cloneNode(map.get(k)));
        n++;
      }
    },
  });
  stats.proxies = (stats.proxies || 0) + n;
  return n;
}

/** Aplatissement du flux : while(true){ switch(order[i++]){ case '0': ...; continue; ... } break; } */
function passUnflatten(ast, stats) {
  let n = 0;
  traverse(ast, {
    WhileStatement(path) {
      const { test, body } = path.node;
      const truthy = staticEval(test);
      if (!truthy || !truthy.v) return;
      const blk = t.isBlockStatement(body) ? body.body : [body];
      const sw = blk.find((s) => t.isSwitchStatement(s));
      if (!sw || !t.isMemberExpression(sw.discriminant, { computed: true })) return;
      const disc = sw.discriminant;
      if (!t.isIdentifier(disc.object)) return;
      if (!(t.isUpdateExpression(disc.property) && disc.property.operator === '++' && t.isIdentifier(disc.property.argument))) return;
      const orderName = disc.object.name;
      const b = path.scope.getBinding(orderName);
      if (!b || !t.isVariableDeclarator(b.path.node)) return;
      let init = b.path.node.init;
      let order = null;
      if (t.isCallExpression(init) && t.isMemberExpression(init.callee) && init.callee.property.name === 'split' && t.isStringLiteral(init.callee.object) && init.arguments.length === 1 && t.isStringLiteral(init.arguments[0])) order = init.callee.object.value.split(init.arguments[0].value);
      else if (t.isArrayExpression(init) && init.elements.every((e) => t.isStringLiteral(e) || t.isNumericLiteral(e))) order = init.elements.map((e) => String(e.value));
      if (!order) return;
      const cases = new Map();
      for (const c of sw.cases) {
        if (!c.test || !(t.isStringLiteral(c.test) || t.isNumericLiteral(c.test))) return;
        const stmts = c.consequent.filter((s) => !t.isContinueStatement(s) && !t.isBreakStatement(s));
        cases.set(String(c.test.value), stmts);
      }
      const out = [];
      for (const k of order) {
        if (!cases.has(k)) return;
        out.push(...cases.get(k));
      }
      // les déclarations de l'ordre et de l'index deviennent inutiles
      const idxName = disc.property.argument.name;
      path.replaceWithMultiple(out);
      for (const nm of [orderName, idxName]) {
        const bb = path.scope.getBinding(nm);
        if (bb && bb.referencePaths.length === 0 && t.isVariableDeclarator(bb.path.node)) bb.path.remove();
      }
      n++;
    },
  });
  stats.unflattened = (stats.unflattened || 0) + n;
  return n;
}

/** eval('...') / Function('...')() dont l'argument est un littéral : on remplace par le code. */
function passEvalUnwrap(ast, stats) {
  let n = 0;
  traverse(ast, {
    ExpressionStatement(path) {
      const e = path.node.expression;
      let src = null;
      if (t.isCallExpression(e) && t.isIdentifier(e.callee, { name: 'eval' }) && e.arguments.length === 1) {
        const r = staticEval(e.arguments[0]);
        if (r && typeof r.v === 'string') src = r.v;
      } else if (t.isCallExpression(e) && e.arguments.length === 0 && (t.isCallExpression(e.callee) || t.isNewExpression(e.callee))) {
        const f = e.callee;
        if (t.isIdentifier(f.callee, { name: 'Function' }) && f.arguments.length >= 1) {
          const r = staticEval(f.arguments[f.arguments.length - 1]);
          if (r && typeof r.v === 'string') src = r.v;
        }
      }
      if (src === null || src.length < 3) return;
      try {
        const inner = parse(src);
        path.replaceWithMultiple(inner.program.body);
        n++;
      } catch { /* pas du JavaScript valide : on laisse */ }
    },
  });
  stats.evalUnwrapped = (stats.evalUnwrapped || 0) + n;
  return n;
}

/** a = 1, b = 2;  ->  a = 1; b = 2; */
function passSplitSequences(ast) {
  let n = 0;
  traverse(ast, {
    ExpressionStatement(path) {
      if (!t.isSequenceExpression(path.node.expression)) return;
      if (!(path.parentPath.isBlockStatement() || path.parentPath.isProgram() || path.parentPath.isSwitchCase())) return;
      path.replaceWithMultiple(path.node.expression.expressions.map((e) => t.expressionStatement(e)));
      n++;
    },
  });
  return n;
}

/** Décodage du tableau de chaînes (javascript-obfuscator & dérivés) dans un bac à sable. */
async function passStringArray(ast, stats) {
  let body = ast.program.body;
  let bodyHolder = ast.program;
  // script entièrement enveloppé dans (function(){ ... })()
  if (body.length === 1 && t.isExpressionStatement(body[0]) && t.isCallExpression(body[0].expression) && t.isFunctionExpression(body[0].expression.callee) && body[0].expression.arguments.length === 0 && body[0].expression.callee.params.length === 0) {
    bodyHolder = body[0].expression.callee.body;
    body = bodyHolder.body;
  }
  // déclarations de premier niveau
  const decl = new Map(); // nom -> index
  const funcs = new Set();
  body.forEach((s, i) => {
    if (t.isFunctionDeclaration(s) && s.id) { decl.set(s.id.name, i); funcs.add(s.id.name); }
    else if (t.isVariableDeclaration(s)) {
      for (const d of s.declarations) if (t.isIdentifier(d.id)) { decl.set(d.id.name, i); if (t.isFunctionExpression(d.init) || t.isArrowFunctionExpression(d.init)) funcs.add(d.id.name); }
    }
  });
  if (!funcs.size) return 0;

  // un alias `const a = decodeur;` (créé par l'obfuscateur, parfois dans chaque fonction) vaut le décodeur lui-même
  const resolve = (scope, name, depth = 0) => {
    if (depth > 6) return null;
    const b = scope.getBinding(name);
    if (!b) return funcs.has(name) && decl.has(name) ? name : null;
    if (b.scope === ast.__programScope || b.scope.block === ast.program || b.scope.block === bodyHolder) {
      if (funcs.has(name)) return name;
    }
    if (!b.constant) return null;
    const node = b.path.node;
    if (t.isVariableDeclarator(node) && t.isIdentifier(node.init)) return resolve(b.path.scope, node.init.name, depth + 1);
    return null;
  };

  // appels candidats : f(littéraux...)
  const calls = new Map(); // nom -> [{path,args}]
  traverse(ast, {
    CallExpression(path) {
      const c = path.node.callee;
      if (!t.isIdentifier(c)) return;
      if (!path.node.arguments.length || path.node.arguments.length > 4) return;
      const vals = path.node.arguments.map(argValue);
      if (vals.some((v) => v === undefined)) return;
      const target = resolve(path.scope, c.name);
      if (!target) return;
      if (!calls.has(target)) calls.set(target, []);
      calls.get(target).push({ path, args: vals });
    },
  });
  const cands = [...calls.entries()].filter(([, l]) => l.length >= 3);
  if (!cands.length) return 0;

  const refsIn = (node) => {
    const s = new Set();
    t.traverseFast(node, (x) => { if (t.isIdentifier(x) && decl.has(x.name)) s.add(x.name); });
    return s;
  };
  const stmtText = (s) => t.isStatement(s) ? s : t.expressionStatement(s);

  let replaced = 0;
  for (const [name, list] of cands) {
    // fermeture des dépendances de premier niveau
    const include = new Set([decl.get(name)]);
    const seen = new Set([name]);
    const queue = [name];
    const addNode = (idx) => {
      include.add(idx);
      for (const r of refsIn(body[idx])) if (!seen.has(r)) { seen.add(r); queue.push(r); }
    };
    addNode(decl.get(name));
    while (queue.length) { const nm = queue.shift(); const idx = decl.get(nm); if (idx !== undefined && !include.has(idx)) addNode(idx); }
    // IIFE de rotation : référence un nom de la fermeture et manipule push / shift
    let grew = true;
    while (grew) {
      grew = false;
      body.forEach((s, i) => {
        if (include.has(i) || !t.isExpressionStatement(s)) return;
        const txt = generate(s, { compact: true }).code;
        if (!/push/.test(txt) || !/shift/.test(txt)) return;
        const refs = refsIn(s);
        if ([...refs].some((r) => seen.has(r))) { addNode(i); grew = true; }
      });
    }
    // une IIFE de rotation dépend aussi du tableau : on referme la boucle
    while (queue.length) { const nm = queue.shift(); const idx = decl.get(nm); if (idx !== undefined && !include.has(idx)) addNode(idx); }

    const prelude = [...include].sort((a, b) => a - b).map((i) => generate(stmtText(body[i]), { compact: false }).code).join('\n');
    if (prelude.length > 3 * 1024 * 1024) continue;
    const uniq = new Map();
    list.forEach((c) => uniq.set(JSON.stringify(c.args), c.args));
    const keys = [...uniq.keys()].slice(0, 20000);
    const res = await runSandbox(prelude, keys.map((k) => [name, uniq.get(k)]));
    if (!Array.isArray(res)) continue;
    const val = new Map();
    keys.forEach((k, idx) => { if (res[idx] && res[idx].ok) val.set(k, res[idx].v); });
    if (!val.size) continue;
    let all = true;
    for (const c of list) {
      const k = JSON.stringify(c.args);
      if (!val.has(k) || c.path.removed) { all = false; continue; }
      c.path.replaceWith(t.stringLiteral(val.get(k)));
      replaced++;
    }
    (ast.__decoders = ast.__decoders || []).push({ holder: bodyHolder, nodes: [...include].map((i) => body[i]), all });
  }
  stats.decodedStrings = (stats.decodedStrings || 0) + replaced;
  return replaced;
}

/** Supprime les alias devenus inutiles puis le décodeur, le tableau et la rotation quand plus rien ne s'en sert. */
function passCleanup(ast, stats) {
  let removed = 0;
  traverse(ast, { Program(path) { path.scope.crawl(); path.stop(); } });
  for (let k = 0; k < 8; k++) {
    let again = false;
    if (k > 0) traverse(ast, { Program(path) { path.scope.crawl(); path.stop(); } });
    traverse(ast, {
      VariableDeclarator(path) {
        if (!t.isIdentifier(path.node.id) || !t.isIdentifier(path.node.init)) return;
        const b = path.scope.getBinding(path.node.id.name);
        if (b && b.referencePaths.length === 0 && b.constantViolations.length === 0) { path.remove(); removed++; again = true; }
      },
    });
    if (!again) break;
  }
  for (const d of ast.__decoders || []) {
    if (!d.all) continue;
    const mine = new Set(d.nodes);
    const names = new Set();
    for (const n of d.nodes) {
      if (t.isFunctionDeclaration(n) && n.id) names.add(n.id.name);
      else if (t.isVariableDeclaration(n)) for (const dd of n.declarations) if (t.isIdentifier(dd.id)) names.add(dd.id.name);
    }
    // alias de premier niveau (const x = decodeur;) : ils partent avec le décodeur
    for (let k = 0; k < 4; k++) {
      for (const st of d.holder.body) {
        if (mine.has(st) || !t.isVariableDeclaration(st)) continue;
        if (st.declarations.every((dd) => t.isIdentifier(dd.id) && t.isIdentifier(dd.init) && names.has(dd.init.name))) {
          mine.add(st);
          st.declarations.forEach((dd) => names.add(dd.id.name));
        }
      }
    }
    let used = false;
    for (const st of d.holder.body) {
      if (mine.has(st) || used) continue;
      t.traverseFast(st, (x) => { if (t.isIdentifier(x) && names.has(x.name)) { used = true; } });
    }
    if (used) continue;
    d.holder.body = d.holder.body.filter((st) => !mine.has(st));
    removed += mine.size;
  }
  stats.cleaned = (stats.cleaned || 0) + removed;
  return removed;
}

/** obj["length"] -> obj.length ; { "a": 1 } -> { a: 1 } */
function passMemberDots(ast) {
  const ok = (s) => /^[A-Za-z_$][\w$]*$/.test(s);
  traverse(ast, {
    MemberExpression(path) {
      const p = path.node.property;
      if (path.node.computed && t.isStringLiteral(p) && ok(p.value)) { path.node.computed = false; path.node.property = t.identifier(p.value); }
    },
    ObjectProperty(path) {
      const k = path.node.key;
      if (!path.node.computed && t.isStringLiteral(k) && ok(k.value)) path.node.key = t.identifier(k.value);
    },
  });
}

/** Variables / fonctions _0xabc123 -> var_1, func_2, arg_3 */
function passRename(ast, stats) {
  let counter = 0;
  const jobs = [];
  traverse(ast, {
    Scopable(path) {
      for (const [name, b] of Object.entries(path.scope.bindings)) {
        if (!/^_0x[0-9a-f]{3,8}$/i.test(name)) continue;
        if (b.scope !== path.scope) continue;
        jobs.push({ scope: path.scope, name, kind: b.kind });
      }
    },
  });
  const seen = new Set();
  for (const j of jobs) {
    const key = j.scope.uid + ':' + j.name;
    if (seen.has(key)) continue;
    seen.add(key);
    counter++;
    const prefix = j.kind === 'param' ? 'arg' : j.kind === 'hoisted' ? 'func' : 'var';
    let nn = `${prefix}_${counter}`;
    while (j.scope.hasBinding(nn) || j.scope.hasGlobal(nn)) nn += '_';
    try { j.scope.rename(j.name, nn); } catch { /* ignoré */ }
  }
  stats.renamed = (stats.renamed || 0) + counter;
  return counter;
}

/* ------------------------------------------------------------------ */
/*  Dépaqueteurs textuels                                              */
/* ------------------------------------------------------------------ */
/** Dean Edwards packer : eval(function(p,a,c,k,e,d){...}('payload',base,count,'k|e|y'.split('|'),0,{})) */
function unpackPacker(code) {
  const m = /\}\s*\(\s*'((?:[^'\\]|\\.)*)'\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*'((?:[^'\\]|\\.)*)'\s*\.split\(\s*'\|'\s*\)/s.exec(code) || /\}\s*\(\s*"((?:[^"\\]|\\.)*)"\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*"((?:[^"\\]|\\.)*)"\s*\.split\(\s*"\|"\s*\)/s.exec(code);
  if (!m || !/eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k/.test(code)) return null;
  const unesc = (s) => s.replace(/\\(.)/gs, (_, c) => (c === 'n' ? '\n' : c === 't' ? '\t' : c));
  let p = unesc(m[1]);
  const radix = Number(m[2]);
  let count = Number(m[3]);
  const k = unesc(m[4]).split('|');
  const enc = (c) => (c < radix ? '' : enc(Math.floor(c / radix))) + ((c = c % radix) > 35 ? String.fromCharCode(c + 29) : c.toString(36));
  const dict = {};
  while (count--) dict[enc(count)] = k[count] || enc(count);
  p = p.replace(/\b\w+\b/g, (w) => (dict[w] !== undefined ? dict[w] : w));
  return p;
}

/** JSFuck : on évalue l'expression (sans l'appel final) pour récupérer la source de la fonction produite. */
async function decodeJsfuck(code) {
  const body = code.trim().replace(/;$/, '');
  if (!body.endsWith('()')) return null;
  const inner = body.slice(0, -2);
  const r = await runSandbox(`function __x(){ var f = (${inner}); return typeof f === 'function' ? String(f) : ''; }`, [['__x', []]]);
  if (!Array.isArray(r) || !r[0] || !r[0].ok || !r[0].v) return null;
  const m = /^function anonymous\([^)]*\)\s*\{\n?([\s\S]*?)\n?\}$/.exec(r[0].v);
  return m ? m[1] : null;
}

/* ------------------------------------------------------------------ */
/*  Pipeline                                                           */
/* ------------------------------------------------------------------ */
async function deobfuscate(code, techniques) {
  const stats = {};
  const steps = [];
  let cur = code;
  let changedAny = false;
  for (let round = 0; round < 6; round++) {
    let progress = false;
    // 1) dépaqueteurs textuels
    const unp = unpackPacker(cur);
    if (unp) { cur = unp; stats.packer = (stats.packer || 0) + 1; progress = true; changedAny = true; continue; }
    if (techniques.includes('JSFuck')) {
      const d = await decodeJsfuck(cur);
      if (d) { cur = d; stats.jsfuck = 1; progress = true; changedAny = true; continue; }
    }
    // 2) passes AST
    let ast;
    try { ast = parse(cur); } catch (e) { if (round === 0) throw e; break; }
    let n = 0;
    n += passFold(ast, stats);
    n += passInlineConsts(ast, stats);
    n += passObjectProxies(ast, stats);
    n += passUnflatten(ast, stats);
    n += passEvalUnwrap(ast, stats);
    n += await passStringArray(ast, stats);
    n += passFold(ast, stats);
    n += passCleanup(ast, stats);
    n += passSplitSequences(ast);
    if (n > 0) { progress = true; changedAny = true; }
    const last = round === 5 || n === 0;
    if (last) passRename(ast, stats);
    passMemberDots(ast);
    // nettoyer les raw pour que les \x et 0x soient réécrits proprement
    traverse(ast, { StringLiteral(p) { if (p.node.extra) delete p.node.extra.raw; }, NumericLiteral(p) { if (p.node.extra) delete p.node.extra.raw; } });
    cur = generate(ast, { comments: true, compact: false, jsescOption: { minimal: true, quotes: 'double' } }).code;
    if (!progress) break;
  }
  const label = {
    packer: 'paquet Dean Edwards décodé', jsfuck: 'JSFuck décodé', decodedStrings: 'chaînes décodées (tableau de chaînes)', unflattened: 'boucles de flux de contrôle remises en ordre',
    evalUnwrapped: 'eval() déballés', cleaned: 'éléments de décodage supprimés', folded: 'expressions calculées', inlined: 'constantes remplacées', proxies: 'proxys d’objets remplacés', renamed: 'variables renommées',
  };
  for (const [k, v] of Object.entries(stats)) if (v) steps.push(`${v} ${label[k] || k}`);
  return { code: cur, changed: changedAny || stats.renamed > 0 || code !== cur, steps };
}

async function main() {
  const items = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
  for (const it of items) {
    let out;
    try {
      const r = await deobfuscate(it.code, it.techniques || []);
      out = { i: it.i, code: r.code, changed: r.changed, steps: r.steps };
    } catch (e) {
      out = { i: it.i, error: String((e && e.message) || e).slice(0, 300) };
    }
    process.stdout.write(JSON.stringify(out) + '\n');
  }
  process.exit(0);
}

if (require.main === module) main();
module.exports = { deobfuscate };
