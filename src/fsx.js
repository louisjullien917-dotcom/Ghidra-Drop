// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Louis
'use strict';
// Dans Electron, le module « fs » traite les fichiers .asar comme des dossiers : impossible de les lire
// comme des archives. « original-fs » est le fs normal (sans cette magie) ; hors Electron on retombe sur fs.
let fsx;
try { fsx = require('original-fs'); } catch { fsx = require('fs'); }
module.exports = fsx;
