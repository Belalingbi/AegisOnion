'use strict';

/**
 * AegisOnion — Politique de Sécurité, Durcissement & Moteur Shields
 * Auteur : Belalingbi Steve (CyberAnonymat Project)
 */

const BROWSER_MODES = Object.freeze({
  standard: {
    id: 'standard',
    label: 'Standard (Shields)',
    partition: 'persist:aegis-standard',
    shieldsEnabled: true,
    httpsFirst: true,
    javascript: true,
    wasm: true,
    webrtcPolicy: 'disable_non_proxied_udp',
    torProxy: false,
    antiFingerprintLevel: 'balanced',
    blockThirdPartyCookies: true,
    allowExtensions: true,
    description: 'Navigation rapide avec blocage actif des trackers, publicités, cryptomineurs et HTTPS-First.'
  },
  container: {
    id: 'container',
    label: 'Conteneur Isolé',
    partition: 'aegis-container-ephemeral',
    shieldsEnabled: true,
    httpsFirst: true,
    javascript: true,
    wasm: true,
    webrtcPolicy: 'disable_non_proxied_udp',
    torProxy: false,
    antiFingerprintLevel: 'strict',
    blockThirdPartyCookies: true,
    allowExtensions: false,
    description: 'Isolation stricte par session : cookies, IndexedDB, localStorage et cache purgés à la fermeture.'
  },
  anonymous: {
    id: 'anonymous',
    label: 'Anonyme (Tor)',
    partition: 'aegis-anonymous-tor',
    shieldsEnabled: true,
    httpsFirst: true,
    javascript: true,
    wasm: false,
    webrtcPolicy: 'disable_all',
    torProxy: true,
    antiFingerprintLevel: 'tor-standard',
    blockThirdPartyCookies: true,
    allowExtensions: false,
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0',
    description: 'Routage SOCKS5h Tor isolé (fail-closed), WebRTC désactivé, anti-fingerprinting strict et résolution .onion.'
  },
  quarantine: {
    id: 'quarantine',
    label: 'Quarantaine (No-JS)',
    partition: 'aegis-quarantine-readonly',
    shieldsEnabled: true,
    httpsFirst: true,
    javascript: false,
    wasm: false,
    webrtcPolicy: 'disable_all',
    torProxy: false,
    antiFingerprintLevel: 'maximum',
    blockThirdPartyCookies: true,
    allowExtensions: false,
    description: 'Mode lecture seule pour liens suspects : JavaScript, WebAssembly et téléchargements totalement bloqués.'
  }
});

// Liste de blocage de base (trackers, régies publicitaires, télémétrie, cryptomineurs)
const CORE_BLOCKLIST_DOMAINS = new Set([
  'doubleclick.net',
  'googlesyndication.com',
  'googleadservices.com',
  'google-analytics.com',
  'googletagmanager.com',
  'googletagservices.com',
  'facebook.net',
  'connect.facebook.net',
  'pixel.facebook.com',
  'ads-twitter.com',
  'analytics.twitter.com',
  'amazon-adsystem.com',
  'adnxs.com',
  'rubiconproject.com',
  'pubmatic.com',
  'openx.net',
  'criteo.com',
  'criteo.net',
  'outbrain.com',
  'taboola.com',
  'scorecardresearch.com',
  'quantserve.com',
  'hotjar.com',
  'mixpanel.com',
  'segment.io',
  'segment.com',
  'amplitude.com',
  'sentry.io',
  'bugsnag.com',
  'newrelic.com',
  'nr-data.net',
  'coinhive.com',
  'coin-hive.com',
  'jsecoin.com',
  'cryptoloot.pro',
  'minero.cc',
  'webminepool.com',
  'omtrdc.net',
  'demdex.net',
  'krxd.net',
  'bluekai.com',
  'mathtag.com',
  'bing.com/bat.js',
  'bat.bing.com',
  'ads.yahoo.com',
  'advertising.com',
  'clarity.ms',
  'tiktok.com/i18n/pixel',
  'analytics.tiktok.com',
  'snapchat.com/scevent',
  'tr.snapchat.com'
]);

const TRACKING_QUERY_PARAMS = new Set([
  'fbclid',
  'gclid',
  'dclid',
  'msclkid',
  'mc_cid',
  'mc_eid',
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'igshid',
  '_hsenc',
  '_hsmi',
  'vero_id'
]);

const DANGEROUS_SCHEMES = new Set([
  'javascript:',
  'vbscript:',
  'data:',
  'file:',
  'blob:',
  'filesystem:'
]);

const SENSITIVE_PERMISSIONS = new Set([
  'geolocation',
  'media',
  'mediaKeySystem',
  'midi',
  'midiSysex',
  'notifications',
  'pointerLock',
  'hid',
  'serial',
  'usb',
  'bluetooth',
  'clipboard-read',
  'idle-detection',
  'window-management',
  'local-fonts'
]);

/**
 * Retourne la configuration d'un mode de navigation (défaut: standard).
 */
function getModeConfig(modeId) {
  return BROWSER_MODES[modeId] || BROWSER_MODES.standard;
}

/**
 * Génère un identifiant de partition unique pour un onglet en mode Conteneur.
 */
function getPartitionForTab(modeId, containerId = 'default') {
  const mode = getModeConfig(modeId);
  if (modeId === 'container') {
    const safeId = String(containerId).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 32) || 'default';
    return `aegis-container-${safeId}`;
  }
  return mode.partition;
}

/**
 * Valide et normalise une URL saisie par l'utilisateur ou un lien.
 * Applique HTTPS-First (sauf .onion et localhost).
 */
function normalizeAndValidateUrl(rawInput, options = {}) {
  const { httpsFirst = true, allowOnion = false, defaultSearchEngine = 'https://duckduckgo.com/?q=' } = options;
  if (typeof rawInput !== 'string') {
    return { valid: false, reason: 'Entrée invalide' };
  }

  const trimmed = rawInput.trim();
  if (!trimmed) {
    return { valid: false, reason: 'URL vide' };
  }

  // Bloquer les schémas dangereux
  const lower = trimmed.toLowerCase();
  for (const scheme of DANGEROUS_SCHEMES) {
    if (lower.startsWith(scheme)) {
      return { valid: false, reason: `Schéma bloqué par politique de sécurité (${scheme})` };
    }
  }

  // Détecter si c'est une requête de recherche plutôt qu'une URL
  const looksLikeUrl =
    /^https?:\/\//i.test(trimmed) ||
    /^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(:\d+)?(\/.*)?$/.test(trimmed) ||
    /^localhost(:\d+)?(\/.*)?$/i.test(trimmed) ||
    /^\[?[0-9a-fA-F:]+\]?(:\d+)?(\/.*)?$/.test(trimmed);

  let candidate = trimmed;
  if (!looksLikeUrl) {
    candidate = defaultSearchEngine + encodeURIComponent(trimmed);
  } else if (!/^https?:\/\//i.test(candidate)) {
    const isLocal = /^localhost(:\d+)?(\/|$)/i.test(candidate) || /^127\.0\.0\.1(:\d+)?(\/|$)/.test(candidate);
    const isOnion = /^[a-z2-7]{16,56}\.onion(:\d+)?(\/|$)/i.test(candidate);
    candidate = (isLocal || isOnion ? 'http://' : 'https://') + candidate;
  }

  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { valid: false, reason: 'URL malformée' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, reason: `Protocole non autorisé : ${parsed.protocol}` };
  }

  const hostname = parsed.hostname.toLowerCase();
  const isOnion = hostname.endsWith('.onion');
  const isLocal = hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';

  // Anti-fuite DNS : interdire .onion hors Mode Anonyme Tor
  if (isOnion && !allowOnion) {
    return {
      valid: false,
      isOnion: true,
      reason: 'Les adresses .onion nécessitent le Mode Anonyme (Tor) pour éviter toute fuite DNS.'
    };
  }

  // HTTPS-First upgrade
  if (httpsFirst && parsed.protocol === 'http:' && !isOnion && !isLocal) {
    parsed.protocol = 'https:';
  }

  return {
    valid: true,
    url: parsed.toString(),
    hostname,
    isOnion,
    isLocal,
    upgradedToHttps: parsed.protocol === 'https:' && candidate.startsWith('http://')
  };
}

/**
 * Supprime les paramètres de tracking connus d'une URL.
 */
function stripTrackingParams(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    let stripped = 0;
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (TRACKING_QUERY_PARAMS.has(key.toLowerCase())) {
        parsed.searchParams.delete(key);
        stripped++;
      }
    }
    return { url: parsed.toString(), stripped };
  } catch {
    return { url: rawUrl, stripped: 0 };
  }
}

/**
 * Vérifie si un nom d'hôte correspond à la liste de blocage (sous-domaines inclus).
 */
function isDomainBlocked(hostname, customBlocklist = []) {
  if (!hostname || typeof hostname !== 'string') return false;
  const host = hostname.toLowerCase().replace(/\.$/, '');

  const parts = host.split('.');
  for (let i = 0; i < parts.length - 1; i++) {
    const suffix = parts.slice(i).join('.');
    if (CORE_BLOCKLIST_DOMAINS.has(suffix)) {
      return true;
    }
    if (Array.isArray(customBlocklist) && customBlocklist.includes(suffix)) {
      return true;
    }
  }
  return false;
}

/**
 * Évalue le niveau de risque d'une URL/page (0 à 100).
 */
function computePageRiskScore({ url, isHttps, blockedCount = 0, certError = false, modeId = 'standard' }) {
  let score = 0;
  const reasons = [];

  if (certError) {
    score += 55;
    reasons.push('Certificat TLS invalide ou suspect');
  }
  if (!isHttps && url && !url.includes('.onion') && !url.startsWith('http://localhost') && !url.startsWith('http://127.0.0.1')) {
    score += 30;
    reasons.push('Connexion non chiffrée (HTTP)');
  }
  if (blockedCount > 0) {
    const trackerPenalty = Math.min(25, blockedCount * 3);
    score += trackerPenalty;
    reasons.push(`${blockedCount} tracker(s)/script(s) bloqué(s)`);
  }
  if (url) {
    try {
      const parsed = new URL(url);
      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname) && parsed.hostname !== '127.0.0.1') {
        score += 15;
        reasons.push('Accès direct par adresse IP');
      }
      if (parsed.hostname.includes('xn--')) {
        score += 15;
        reasons.push('Nom de domaine internationalisé (Punycode / risque homographe)');
      }
    } catch {
      score += 20;
    }
  }

  if (modeId === 'quarantine') {
    score = Math.max(0, score - 20);
  }

  score = Math.min(100, Math.max(0, score));
  let level = 'low';
  if (score >= 50) level = 'high';
  else if (score >= 20) level = 'medium';

  return { score, level, reasons };
}

/**
 * Politique de permissions stricte : refuse les API sensibles par défaut.
 */
function isPermissionAllowed(permission, modeId) {
  if (modeId === 'quarantine' || modeId === 'anonymous') {
    return false;
  }
  if (SENSITIVE_PERMISSIONS.has(permission)) {
    return false;
  }
  return permission === 'fullscreen' || permission === 'clipboard-sanitized-write';
}

module.exports = {
  BROWSER_MODES,
  CORE_BLOCKLIST_DOMAINS,
  TRACKING_QUERY_PARAMS,
  DANGEROUS_SCHEMES,
  SENSITIVE_PERMISSIONS,
  getModeConfig,
  getPartitionForTab,
  normalizeAndValidateUrl,
  stripTrackingParams,
  isDomainBlocked,
  computePageRiskScore,
  isPermissionAllowed
};
