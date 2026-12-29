'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');

const {
  getModeConfig,
  getPartitionForTab,
  normalizeAndValidateUrl,
  stripTrackingParams,
  isDomainBlocked,
  computePageRiskScore,
  isPermissionAllowed
} = require('../src/main/security-policy');
const { TorBridge } = require('../src/main/tor-bridge');

describe('AegisOnion — Tests de Cybersécurité & Anti-Fuite', () => {
  it('bloque les schémas dangereux (XSS / LFI)', () => {
    for (const bad of ['javascript:alert(1)', 'vbscript:msgbox(1)', 'data:text/html,<script>alert(1)</script>', 'file:///C:/Windows/System32']) {
      const res = normalizeAndValidateUrl(bad);
      assert.equal(res.valid, false, `Devrait bloquer ${bad}`);
    }
  });

  it('empêche la fuite DNS des domaines .onion hors Mode Anonyme', () => {
    const onion = 'http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion';
    const blocked = normalizeAndValidateUrl(onion, { allowOnion: false, httpsFirst: true });
    assert.equal(blocked.valid, false);
    assert.equal(blocked.isOnion, true);

    const allowed = normalizeAndValidateUrl(onion, { allowOnion: true, httpsFirst: true });
    assert.equal(allowed.valid, true);
    assert.ok(allowed.url.startsWith('http://'));
  });

  it('applique HTTPS-First sur les domaines publics', () => {
    const res = normalizeAndValidateUrl('http://example.com/path', { httpsFirst: true });
    assert.equal(res.valid, true);
    assert.equal(res.url, 'https://example.com/path');
    assert.equal(res.upgradedToHttps, true);
  });

  it('garantit l’isolation stricte des partitions entre modes et conteneurs', () => {
    const pStd = getPartitionForTab('standard');
    const pAnon = getPartitionForTab('anonymous');
    const pQuar = getPartitionForTab('quarantine');
    const pC1 = getPartitionForTab('container', 'osint-1');
    const pC2 = getPartitionForTab('container', 'osint-2');

    const all = new Set([pStd, pAnon, pQuar, pC1, pC2]);
    assert.equal(all.size, 5);
  });

  it('désactive JS, WASM et permissions en Mode Quarantaine', () => {
    const q = getModeConfig('quarantine');
    assert.equal(q.javascript, false);
    assert.equal(q.wasm, false);
    assert.equal(isPermissionAllowed('geolocation', 'quarantine'), false);
    assert.equal(isPermissionAllowed('media', 'quarantine'), false);
    assert.equal(isPermissionAllowed('fullscreen', 'quarantine'), false);
  });

  it('bloque les trackers, publicités et cryptomineurs connus (sous-domaines inclus)', () => {
    assert.equal(isDomainBlocked('doubleclick.net'), true);
    assert.equal(isDomainBlocked('stats.g.doubleclick.net'), true);
    assert.equal(isDomainBlocked('www.google-analytics.com'), true);
    assert.equal(isDomainBlocked('coinhive.com'), true);
    assert.equal(isDomainBlocked('duckduckgo.com'), false);
  });

  it('supprime les paramètres de tracking des URLs', () => {
    const cleaned = stripTrackingParams('https://example.com/article?id=42&fbclid=abc&utm_source=x');
    assert.equal(cleaned.stripped, 2);
    assert.equal(cleaned.url, 'https://example.com/article?id=42');
  });

  it('calcule correctement le score de risque', () => {
    const safe = computePageRiskScore({ url: 'https://example.com', isHttps: true, blockedCount: 0 });
    assert.equal(safe.level, 'low');

    const risky = computePageRiskScore({ url: 'http://198.51.100.10/login', isHttps: false, blockedCount: 5, certError: true });
    assert.equal(risky.level, 'high');
    assert.ok(risky.score >= 50);
  });

  it('configure Tor SOCKS5h en mode Fail-Closed sans bypass', () => {
    const bridge = new TorBridge();
    const proxy = bridge.getSocks5hProxyConfig();
    assert.equal(proxy.mode, 'fixed_servers');
    assert.equal(proxy.proxyRules, 'socks5://127.0.0.1:9050');
    assert.equal(proxy.proxyBypassRules, '');
  });

  it('valide le protocole Native Messaging Python (actions autorisées vs refusées)', () => {
    const hostPath = path.join(__dirname, '..', 'extension', 'native_host', 'host.py');
    const pyScript = `
import importlib.util
spec = importlib.util.spec_from_file_location("host", r"${hostPath.replace(/\\/g, '\\\\')}")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
assert mod.handle_request({"action": "EXEC_SHELL"})["ok"] is False
assert mod.handle_request({"action": "SET_SECURITY_LEVEL", "payload": {"level": "invalid"}})["ok"] is False
assert mod.handle_request({"action": "SET_SECURITY_LEVEL", "payload": {"level": "safest"}})["ok"] is True
assert mod.handle_request({"action": "ROTATE_IDENTITY"})["rotated"] is True
print("OK")
`;
    const out = execFileSync('python', ['-c', pyScript], { encoding: 'utf8' }).trim();
    assert.equal(out, 'OK');
  });

  it('vérifie la configuration multi-plateforme (Windows, Linux, macOS, Android)', () => {
    const fs = require('node:fs');
    const root = path.join(__dirname, '..');
    assert.equal(fs.existsSync(path.join(root, 'electron-builder.yml')), true);
    assert.equal(fs.existsSync(path.join(root, 'android', 'app', 'src', 'main', 'AndroidManifest.xml')), true);
    assert.equal(fs.existsSync(path.join(root, 'android', 'app', 'src', 'main', 'java', 'com', 'cyberanonymat', 'aegisonion', 'SecurityPolicy.kt')), true);
  });
});
