'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');

let electronPath;
try {
  electronPath = require('electron');
} catch (err) {
  console.error('❌ Electron introuvable. Exécutez d’abord "npm install".', err.message);
  process.exit(1);
}

if (!electronPath || !fs.existsSync(electronPath)) {
  console.error('❌ Binaire Electron manquant :', electronPath);
  process.exit(1);
}

const env = { ...process.env };
delete env.ELECTRON_RUN_AS_NODE;

const args = [path.resolve(__dirname, '..', 'src', 'main', 'main.js')];
if (process.platform === 'linux' && process.env.AEGISONION_NO_SANDBOX === '1') {
  args.push('--no-sandbox');
}

const child = spawn(electronPath, args, {
  stdio: 'inherit',
  env
});

child.on('error', (err) => {
  console.error('❌ Échec du lancement d’AegisOnion :', err.message);
  process.exit(1);
});

child.on('close', (code) => {
  process.exit(code ?? 0);
});
