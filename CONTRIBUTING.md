# Contribuer
Merci ! En contribuant, vous acceptez que votre code soit publié sous GNU AGPL-3.0-or-later (voir `LICENSE`). Ouvrez d'abord une *issue* pour les gros changements.

1. `git clone` puis `npm ci`.
2. `npm start` pour lancer, `npm run lint` et `npm test` avant chaque PR (les tests n'ont besoin ni de Ghidra ni d'Internet).
3. Un changement = une PR courte, avec un test quand c'est possible (`scripts/test-*.js`, échantillons dans `tests/fixtures/`).
4. N'ajoutez jamais de logiciel propriétaire ou de malware réel dans `tests/fixtures/` : uniquement des échantillons que vous avez générés.
5. Messages de commit clairs ; mettez à jour `CHANGELOG.md`.

Style : JavaScript Node/Electron, `'use strict'`, pas de dépendance ajoutée sans raison (licence compatible avec l'AGPL-3.0 : MIT, ISC, BSD, Apache-2.0, LGPL ; pas de licence propriétaire).
Nouveau désobfuscateur : ajoutez la détection dans `src/deobf/`, une fixture et un test ; il ne doit **jamais** exécuter le code analysé hors du bac à sable de `worker.js`.
