'use strict';

const fs = require('node:fs');
const path = require('node:path');

/**
 * AegisOnion — Vérification statique de sécurité (SAST léger)
 * Vérifie l'absence de primitives dangereuses et la validité des manifests.
 */

const ROOT = path.join(__dirname, '..');
const TARGET_DIRS = ['src', 'extension'];
const FORBIDDEN_PATTERNS = [
  { name: 'eval()', regex: /\beval\s*\(/ },
  { name: 'new Function()', regex: /\bnew\s+Function\s*\(/ },
  { name: 'nodeIntegration: true', regex: /nodeIntegration\s*:\s*true/ },
  { name: 'contextIsolation: false', regex: /contextIsolation\s*:\s*false/ },
  { name: 'sandbox: false', regex: /sandbox\s*:\s*false/ },
  { name: 'webSecurity: false', regex: /webSecurity\s*:\s*false/ }
];

const findings = [];

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full);
    } else if (entry.name.endsWith('.js') || entry.name.endsWith('.html')) {
      const content = fs.readFileSync(full, 'utf8');
      for (const rule of FORBIDDEN_PATTERNS) {
        if (rule.regex.test(content)) {
          findings.push(`${path.relative(ROOT, full)} -> Motif interdit détecté : ${rule.name}`);
        }
      }
    }
  }
}

for (const dir of TARGET_DIRS) {
  const full = path.join(ROOT, dir);
  if (fs.existsSync(full)) walk(full);
}

// Validation JSON de l'extension
const manifestPath = path.join(ROOT, 'extension', 'manifest.json');
const blocklistPath = path.join(ROOT, 'extension', 'rules', 'blocklist_core.json');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
const blocklist = JSON.parse(fs.readFileSync(blocklistPath, 'utf8'));

if (manifest.manifest_version !== 3) {
  findings.push('extension/manifest.json -> manifest_version doit être 3');
}
if (!Array.isArray(blocklist) || blocklist.length === 0) {
  findings.push('extension/rules/blocklist_core.json -> doit contenir au moins une règle');
}

// Vérifications de durcissement Electron & Android
const mainJs = fs.readFileSync(path.join(ROOT, 'src', 'main', 'main.js'), 'utf8');
for (const required of ['isTrustedUiSender', 'certificate-error', 'setWindowOpenHandler', 'will-attach-webview']) {
  if (!mainJs.includes(required)) {
    findings.push(`src/main/main.js -> primitive de durcissement manquante : ${required}`);
  }
}

const androidManifestPath = path.join(ROOT, 'android', 'app', 'src', 'main', 'AndroidManifest.xml');
if (fs.existsSync(androidManifestPath)) {
  const androidManifest = fs.readFileSync(androidManifestPath, 'utf8');
  if (!androidManifest.includes('android:usesCleartextTraffic="false"')) {
    findings.push('android/AndroidManifest.xml -> usesCleartextTraffic="false" requis');
  }
  if (!androidManifest.includes('android:allowBackup="false"')) {
    findings.push('android/AndroidManifest.xml -> allowBackup="false" requis');
  }
}

if (findings.length > 0) {
  console.error('❌ Échec de l’analyse statique de sécurité :');
  for (const f of findings) console.error(' -', f);
  process.exit(1);
}

console.log('✅ Analyse statique de sécurité réussie (0 motif interdit, Manifest V3 valide).');
