// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Décompilation assistée par un modèle local au format .gguf (node-llama-cpp). Rien ne quitte l'ordinateur.
const fs = require('fs');

const MODES = {
  rewrite: {
    system: 'Tu es un expert en rétro-ingénierie. On te donne le code décompilé d’une fonction (Ghidra, jadx, etc.). Réponds uniquement par le code réécrit en langage {lang}, lisible : noms de variables et de fonctions explicites, structure claire, commentaires courts en français. Ne change pas le comportement. Aucune phrase en dehors du code.',
    ask: (name, code) => `Réécris proprement la fonction « ${name} » :\n\n${code}`,
  },
  explain: {
    system: 'Tu es un expert en rétro-ingénierie. Explique en français, simplement et précisément, ce que fait la fonction décompilée fournie : but, paramètres, valeur retournée, appels notables, comportements suspects éventuels. Réponse courte (moins de 15 lignes).',
    ask: (name, code) => `Que fait la fonction « ${name} » ?\n\n${code}`,
  },
  readable: {
    system: 'Tu es un expert en rétro-ingénierie. On te donne des instructions assembleur. Traduis-les en code C lisible et commenté en français (variables explicites). Réponds uniquement par le code C, puis une phrase d’explication en commentaire.',
    ask: (name, code) => `Traduis en C lisible :\n\n${code}`,
  },
  asmedit: {
    system: 'Tu es un expert en assembleur. On te donne des instructions assembleur (syntaxe Intel) et une demande de modification en français. Réponds uniquement par les instructions modifiées, une par ligne, même syntaxe, sans adresses ni octets, sans texte autour, sans bloc de code. Le nouveau code doit être AUSSI COURT OU PLUS COURT que l’original (il sera complété par des NOP) et rester valide : ne change que le nécessaire.',
    ask: (name, code, extra) => `Code actuel :\n${code}\n\nDemande : ${extra}`,
  },
  edittext: {
    system: 'Tu modifies un texte selon une demande en français. Réponds uniquement par le nouveau texte complet, sans commentaire ni guillemets autour.',
    ask: (name, code, extra) => `Texte actuel :\n${code}\n\nDemande : ${extra}`,
  },
  names: {
    system: 'Tu es un expert en rétro-ingénierie. Propose des noms explicites pour la fonction et ses variables locales. Réponds uniquement par une liste « ancien_nom -> nouveau_nom », une par ligne, puis une ligne « fonction : nom_proposé ».',
    ask: (name, code) => `Propose des noms pour « ${name} » :\n\n${code}`,
  },
};

let lib = null, llama = null, model = null, context = null, loaded = '';
let busy = Promise.resolve();
let abort = null;

async function lazyLib() {
  if (!lib) lib = await import('node-llama-cpp');
  return lib;
}

async function unload() {
  try { await context?.dispose(); } catch {}
  try { await model?.dispose(); } catch {}
  context = model = null; loaded = '';
}

async function ensure(file, onNote) {
  if (loaded === file && model && context) return;
  if (!file || !fs.existsSync(file)) throw new Error('Aucun modèle .gguf choisi : sélectionnez-en un dans Réglages › IA locale.');
  if (!/\.gguf$/i.test(file)) throw new Error('Le fichier doit être un modèle .gguf.');
  await unload();
  const l = await lazyLib();
  onNote && onNote('Chargement du modèle…');
  if (!llama) {
    try { llama = await l.getLlama(); } catch { llama = await l.getLlama({ gpu: false }); }
  }
  try {
    try { model = await llama.loadModel({ modelPath: file }); }
    catch {
      // GPU indisponible ou mémoire insuffisante : nouvel essai sur processeur
      llama = await l.getLlama({ gpu: false });
      model = await llama.loadModel({ modelPath: file });
    }
    context = await model.createContext({ contextSize: { min: 2048, max: 8192 } });
  } catch (e) {
    await unload();
    throw new Error('Impossible de charger ce modèle .gguf (fichier incomplet, version non prise en charge ou mémoire insuffisante) : ' + String(e.message || e).slice(0, 140));
  }
  loaded = file;
}

/** Garde le début et la fin d'un code trop long pour la fenêtre du modèle. */
function fit(code, max = 9000) {
  if (code.length <= max) return code;
  const h = Math.floor(max / 2);
  return code.slice(0, h) + '\n/* … partie centrale omise (trop long pour le modèle) … */\n' + code.slice(-h);
}

const LANG = { c: 'C', asm: 'assembleur (le réécrire en C équivalent)', java: 'Java', js: 'JavaScript', py: 'Python', cs: 'C#', txt: 'texte' };

/** Lance une demande. onToken(texte) reçoit le flux. Une seule demande à la fois. */
function run({ file, name, code, lang, mode, extra, onToken, onNote }) {
  const m = MODES[mode];
  if (!m) return Promise.reject(new Error('Mode IA inconnu.'));
  const job = busy.then(async () => {
    await ensure(file, onNote);
    const l = await lazyLib();
    const seq = context.getSequence();
    abort = new AbortController();
    const session = new l.LlamaChatSession({ contextSequence: seq, systemPrompt: m.system.replace('{lang}', LANG[lang] || 'C') });
    let text = '';
    try {
      onNote && onNote('Génération…');
      await session.prompt(m.ask(name, fit(String(code || '')), extra), {
        maxTokens: 1800, temperature: 0.2, signal: abort.signal, stopOnAbortSignal: true,
        onTextChunk: (t) => { text += t; onToken && onToken(t); },
      });
    } finally {
      abort = null;
      try { session.dispose(); } catch {}
      try { seq.dispose(); } catch {}
    }
    return text.trim();
  });
  busy = job.catch(() => {});
  return job;
}

function stop() { try { abort?.abort(); } catch {} }

module.exports = { run, stop, unload, MODES, fit };
