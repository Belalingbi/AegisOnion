'use strict';

const path = require('path');
const { app, BrowserWindow, ipcMain, session, nativeImage } = require('electron');
const {
  BROWSER_MODES,
  getModeConfig,
  getPartitionForTab,
  normalizeAndValidateUrl,
  stripTrackingParams,
  isDomainBlocked,
  computePageRiskScore,
  isPermissionAllowed
} = require('./security-policy');
const { TorBridge } = require('./tor-bridge');

/**
 * AegisOnion — Processus Principal Durci (Electron / Chromium)
 * Auteur : Belalingbi Steve (CyberAnonymat Project)
 */

// --- Durcissement Chromium au démarrage (avant app.whenReady) ---
app.commandLine.appendSwitch('force-webrtc-ip-handling-policy', 'disable_non_proxied_udp');
app.commandLine.appendSwitch('enable-strict-mixed-content-checking');
app.commandLine.appendSwitch('disable-background-networking');
app.commandLine.appendSwitch('disable-breakpad');
app.commandLine.appendSwitch('disable-domain-reliability');
app.commandLine.appendSwitch('no-pings');
app.commandLine.appendSwitch('disable-features', 'AutofillServerCommunication,InterestCohortAPI,Topics,Fledge');

// Stockage local isolé dans le dossier utilisateur (zéro télémétrie)
app.setPath('userData', path.join(app.getPath('appData'), 'AegisOnion'));
if (process.platform === 'win32') {
  app.setAppUserModelId('com.cyberanonymat.aegisonion');
}

const torBridge = new TorBridge();
const configuredPartitions = new Map();
const partitionStats = new Map();

let mainWindow = null;

function getOrCreateStats(partition) {
  if (!partitionStats.has(partition)) {
    partitionStats.set(partition, {
      shieldsEnabled: true,
      blockedRequests: 0,
      upgradedHttps: 0,
      strippedParams: 0,
      recentBlocked: []
    });
  }
  return partitionStats.get(partition);
}

function notifyUi(channel, payload) {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
}

/**
 * Configure et durcit une StoragePartition Electron selon le mode de navigation.
 */
async function configureSessionPartition(modeId, containerId = 'default') {
  const mode = getModeConfig(modeId);
  const partition = getPartitionForTab(mode.id, containerId);
  const ses = session.fromPartition(partition);
  const stats = getOrCreateStats(partition);

  if (configuredPartitions.has(partition)) {
    return { partition, mode };
  }

  // 1. Politique proxy : Tor SOCKS5h fail-closed en Mode Anonyme, direct sinon
  if (mode.torProxy) {
    await torBridge.detectTorDaemon();
    await ses.setProxy(torBridge.getSocks5hProxyConfig());
  } else {
    await ses.setProxy({ mode: 'system' });
  }

  // 2. Politique WebRTC anti-fuite IP
  if (typeof ses.setWebRTCIPHandlingPolicy === 'function') {
    ses.setWebRTCIPHandlingPolicy(
      mode.webrtcPolicy === 'disable_all' ? 'disable_non_proxied_udp' : 'disable_non_proxied_udp'
    );
  }

  // 3. Normalisation User-Agent en Mode Anonyme
  if (mode.userAgent) {
    ses.setUserAgent(mode.userAgent);
  }

  // 4. Permissions strictes (refus par défaut des capteurs, géoloc, USB, etc.)
  ses.setPermissionRequestHandler((_webContents, permission, callback) => {
    callback(isPermissionAllowed(permission, mode.id));
  });
  ses.setPermissionCheckHandler((_webContents, permission) => {
    return isPermissionAllowed(permission, mode.id);
  });

  // 5. Blocage des téléchargements automatiques en Mode Quarantaine
  ses.on('will-download', (event, item) => {
    if (mode.id === 'quarantine') {
      event.preventDefault();
      notifyUi('aegis:download-blocked', {
        partition,
        filename: item.getFilename(),
        reason: 'Téléchargements interdits en Mode Quarantaine'
      });
    }
  });

  // 6. Filtrage réseau actif : Shields, HTTPS-First, anti-fuite .onion, Quarantaine
  ses.webRequest.onBeforeRequest((details, callback) => {
    const rawUrl = details.url;

    // Autoriser devtools/chrome-extension internes si nécessaire
    if (rawUrl.startsWith('devtools://')) {
      return callback({ cancel: false });
    }

    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return callback({ cancel: true });
    }

    const hostname = parsed.hostname.toLowerCase();

    // Anti-fuite DNS : bloquer .onion hors Mode Anonyme
    if (hostname.endsWith('.onion') && !mode.torProxy) {
      stats.blockedRequests += 1;
      notifyUi('aegis:blocked-request', {
        partition,
        url: rawUrl,
        reason: 'Fuite .onion bloquée hors Mode Anonyme'
      });
      return callback({ cancel: true });
    }

    // Mode Quarantaine : bloquer scripts et WebAssembly
    if (mode.id === 'quarantine' && (details.resourceType === 'script' || rawUrl.endsWith('.wasm'))) {
      stats.blockedRequests += 1;
      return callback({ cancel: true });
    }

    // Shields : blocage des trackers / pubs / cryptomineurs
    if (stats.shieldsEnabled && isDomainBlocked(hostname)) {
      stats.blockedRequests += 1;
      stats.recentBlocked = [{ host: hostname, type: details.resourceType, at: Date.now() }, ...stats.recentBlocked].slice(0, 20);
      notifyUi('aegis:blocked-request', {
        partition,
        host: hostname,
        resourceType: details.resourceType,
        totalBlocked: stats.blockedRequests
      });
      return callback({ cancel: true });
    }

    // HTTPS-First upgrade sur requêtes HTTP publiques
    if (
      mode.httpsFirst &&
      parsed.protocol === 'http:' &&
      !hostname.endsWith('.onion') &&
      hostname !== 'localhost' &&
      hostname !== '127.0.0.1'
    ) {
      parsed.protocol = 'https:';
      stats.upgradedHttps += 1;
      return callback({ redirectURL: parsed.toString() });
    }

    // Suppression des paramètres de tracking sur la navigation principale
    if (details.resourceType === 'mainFrame') {
      const cleaned = stripTrackingParams(rawUrl);
      if (cleaned.stripped > 0) {
        stats.strippedParams += cleaned.stripped;
        return callback({ redirectURL: cleaned.url });
      }
    }

    return callback({ cancel: false });
  });

  // 7. Durcissement des en-têtes HTTP (anti-fingerprinting & anti-sniffing)
  ses.webRequest.onHeadersReceived((details, callback) => {
    const headers = { ...details.responseHeaders };
    headers['X-Content-Type-Options'] = ['nosniff'];
    if (mode.id === 'quarantine') {
      headers['Content-Security-Policy'] = [
        "script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';"
      ];
    }
    callback({ responseHeaders: headers });
  });

  // 8. Rejet des certificats invalides (anti-MITM)
  ses.setCertificateVerifyProc((_request, callback) => {
    // 0 = utiliser la vérification Chromium stricte par défaut (rejette les certs invalides)
    callback(-3);
  });

  configuredPartitions.set(partition, mode.id);
  return { partition, mode };
}

/**
 * Purge complète d'une partition (cookies, cache, stockage, DNS).
 */
async function purgeSessionPartition(partition) {
  const ses = session.fromPartition(partition);
  await ses.clearStorageData();
  await ses.clearCache();
  await ses.clearHostResolverCache();
  await ses.clearAuthCache();
  const stats = getOrCreateStats(partition);
  stats.blockedRequests = 0;
  stats.upgradedHttps = 0;
  stats.strippedParams = 0;
  stats.recentBlocked = [];
  return { purged: true, partition };
}

function createMainWindow() {
  const iconPath = path.join(__dirname, '..', '..', 'Logo.png');
  const appIcon = nativeImage.createFromPath(iconPath);

  if (process.platform === 'darwin' && app.dock && !appIcon.isEmpty()) {
    app.dock.setIcon(appIcon);
  }

  mainWindow = new BrowserWindow({
    width: 1360,
    height: 860,
    minWidth: 960,
    minHeight: 620,
    title: 'AegisOnion — Navigateur Sécurisé & Anonyme',
    icon: appIcon.isEmpty() ? iconPath : appIcon,
    backgroundColor: '#0b0f17',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, '..', 'preload', 'ui-preload.js'),
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      webSecurity: true,
      allowRunningInsecureContent: false,
      webviewTag: true,
      spellcheck: false
    }
  });

  // CSP stricte sur l'interface locale du navigateur
  mainWindow.webContents.session.webRequest.onHeadersReceived((details, callback) => {
    if (details.url.startsWith('file://')) {
      callback({
        responseHeaders: {
          ...details.responseHeaders,
          'Content-Security-Policy': [
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none';"
          ]
        }
      });
    } else {
      callback({ responseHeaders: details.responseHeaders });
    }
  });

  // Sécurisation stricte de chaque <webview> attaché (empêche l'escalade de privilèges)
  mainWindow.webContents.on('will-attach-webview', (event, webPreferences, params) => {
    // Supprimer tout preload arbitraire et imposer notre preload anti-fingerprinting
    delete webPreferences.preload;
    webPreferences.nodeIntegration = false;
    webPreferences.contextIsolation = true;
    webPreferences.sandbox = true;
    webPreferences.webSecurity = true;
    webPreferences.allowRunningInsecureContent = false;

    const partition = params.partition || BROWSER_MODES.standard.partition;
    const isQuarantine = partition === BROWSER_MODES.quarantine.partition;

    if (isQuarantine) {
      webPreferences.javascript = false;
    } else {
      webPreferences.preload = path.join(__dirname, '..', 'preload', 'webview-preload.js');
    }

    // Bloquer les URLs dangereuses dès l'attachement
    if (params.src && !params.src.startsWith('http://') && !params.src.startsWith('https://') && params.src !== 'about:blank') {
      event.preventDefault();
    }
  });

  // Empêcher la fenêtre principale de naviguer vers des sites externes
  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (!url.startsWith('file://')) {
      event.preventDefault();
    }
  });

  mainWindow.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
}

// --- Durcissement global de tous les WebContents (anti-popup, anti-fuite, anti-MITM) ---
app.on('web-contents-created', (_event, contents) => {
  if (contents.getType() === 'webview') {
    // Bloquer toute ouverture de fenêtre/popup non contrôlée
    contents.setWindowOpenHandler(() => ({ action: 'deny' }));

    const validateWebviewNavigation = (navEvent, targetUrl) => {
      if (targetUrl === 'about:blank') return;
      const ses = contents.session;
      let modeId = 'standard';
      for (const [part, mId] of configuredPartitions.entries()) {
        if (session.fromPartition(part) === ses) {
          modeId = mId;
          break;
        }
      }
      const mode = getModeConfig(modeId);
      const check = normalizeAndValidateUrl(targetUrl, {
        httpsFirst: mode.httpsFirst,
        allowOnion: mode.torProxy
      });
      if (!check.valid) {
        navEvent.preventDefault();
        notifyUi('aegis:blocked-request', {
          partition: mode.partition,
          url: targetUrl,
          reason: check.reason || 'Navigation bloquée'
        });
      }
    };

    contents.on('will-navigate', validateWebviewNavigation);
    contents.on('will-redirect', validateWebviewNavigation);
  }
});

// Rejet strict de toute erreur de certificat TLS (zéro bypass MITM)
app.on('certificate-error', (event, _webContents, url, error, _certificate, callback) => {
  event.preventDefault();
  callback(false);
  notifyUi('aegis:blocked-request', {
    url,
    reason: `Certificat TLS rejeté (${error})`
  });
});

function isTrustedUiSender(event) {
  if (!mainWindow || mainWindow.isDestroyed()) return false;
  if (!event || event.sender !== mainWindow.webContents) return false;
  const senderUrl = event.senderFrame && event.senderFrame.url ? event.senderFrame.url : '';
  return senderUrl.startsWith('file://');
}

// --- Enregistrement des handlers IPC sécurisés ---
function registerIpcHandlers() {
  ipcMain.handle('aegis:get-modes', (event) => {
    if (!isTrustedUiSender(event)) throw new Error('IPC sender non autorisé');
    return BROWSER_MODES;
  });

  ipcMain.handle('aegis:validate-url', (event, payload) => {
    if (!isTrustedUiSender(event)) throw new Error('IPC sender non autorisé');
    const { rawUrl, modeId } = payload && typeof payload === 'object' ? payload : {};
    const mode = getModeConfig(modeId);
    return normalizeAndValidateUrl(rawUrl, {
      httpsFirst: mode.httpsFirst,
      allowOnion: mode.torProxy
    });
  });

  ipcMain.handle('aegis:configure-partition', async (event, payload) => {
    if (!isTrustedUiSender(event)) throw new Error('IPC sender non autorisé');
    const { modeId, containerId } = payload && typeof payload === 'object' ? payload : {};
    const result = await configureSessionPartition(modeId, containerId);
    return { partition: result.partition, mode: result.mode };
  });

  ipcMain.handle('aegis:tor-status', async (event) => {
    if (!isTrustedUiSender(event)) throw new Error('IPC sender non autorisé');
    return torBridge.detectTorDaemon();
  });

  ipcMain.handle('aegis:rotate-identity', async (event) => {
    if (!isTrustedUiSender(event)) throw new Error('IPC sender non autorisé');
    await purgeSessionPartition(BROWSER_MODES.anonymous.partition);
    return torBridge.requestNewNym();
  });

  ipcMain.handle('aegis:purge-partition', async (event, payload) => {
    if (!isTrustedUiSender(event)) throw new Error('IPC sender non autorisé');
    const { partition } = payload && typeof payload === 'object' ? payload : {};
    if (typeof partition !== 'string' || !partition.includes('aegis-')) {
      return { purged: false, reason: 'Partition non autorisée' };
    }
    return purgeSessionPartition(partition);
  });

  ipcMain.handle('aegis:get-stats', (event, payload) => {
    if (!isTrustedUiSender(event)) throw new Error('IPC sender non autorisé');
    const { partition } = payload && typeof payload === 'object' ? payload : {};
    return getOrCreateStats(partition || BROWSER_MODES.standard.partition);
  });

  ipcMain.handle('aegis:set-shields', (event, payload) => {
    if (!isTrustedUiSender(event)) throw new Error('IPC sender non autorisé');
    const { partition, enabled } = payload && typeof payload === 'object' ? payload : {};
    const stats = getOrCreateStats(partition || BROWSER_MODES.standard.partition);
    stats.shieldsEnabled = Boolean(enabled);
    return { shieldsEnabled: stats.shieldsEnabled };
  });

  ipcMain.handle('aegis:compute-risk', (event, payload) => {
    if (!isTrustedUiSender(event)) throw new Error('IPC sender non autorisé');
    return computePageRiskScore(payload && typeof payload === 'object' ? payload : {});
  });
}

app.whenReady().then(async () => {
  await configureSessionPartition('standard');
  registerIpcHandlers();
  createMainWindow();

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createMainWindow();
    }
  });
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
