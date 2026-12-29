'use strict';

/**
 * AegisOnion — Contrôleur d'interface navigateur (Renderer durci)
 * Aucune utilisation d'innerHTML sur des données externes (protection XSS).
 */

(function () {
  const tabsContainer = document.getElementById('tabs-container');
  const webviewsContainer = document.getElementById('webviews-container');
  const homeView = document.getElementById('home-view');
  const omniboxForm = document.getElementById('omnibox-form');
  const omniboxInput = document.getElementById('omnibox-input');
  const tlsBadge = document.getElementById('tls-badge');
  const riskBadge = document.getElementById('risk-badge');
  const shieldsCountEl = document.getElementById('shields-count');
  const shieldsDrawer = document.getElementById('shields-drawer');
  const statusBanner = document.getElementById('status-banner');
  const statusBannerText = document.getElementById('status-banner-text');

  const toggleShields = document.getElementById('toggle-shields');
  const drawerModeDesc = document.getElementById('drawer-mode-desc');
  const statBlocked = document.getElementById('stat-blocked');
  const statHttps = document.getElementById('stat-https');
  const statParams = document.getElementById('stat-params');
  const torStatusText = document.getElementById('tor-status-text');
  const riskDetailsText = document.getElementById('risk-details-text');
  const blockedList = document.getElementById('blocked-list');

  let modesConfig = {};
  let tabs = [];
  let activeTabId = null;
  let tabSeq = 1;

  function showBanner(message) {
    statusBannerText.textContent = message;
    statusBanner.classList.remove('hidden');
  }

  function hideBanner() {
    statusBanner.classList.add('hidden');
  }

  function getActiveTab() {
    return tabs.find((t) => t.id === activeTabId) || null;
  }

  async function createTab(modeId = 'standard', initialUrl = null) {
    const id = `tab-${tabSeq++}`;
    const containerId = modeId === 'container' ? `c-${Date.now()}-${tabSeq}` : 'default';
    const { partition, mode } = await window.aegisAPI.configurePartition(modeId, containerId);

    const webview = document.createElement('webview');
    webview.setAttribute('partition', partition);
    webview.setAttribute('allowpopups', 'false');
    webview.classList.add('inactive');
    webview.src = 'about:blank';

    const tab = {
      id,
      title: 'Nouvel onglet',
      url: 'about:blank',
      modeId: mode.id,
      partition,
      webview,
      certError: false
    };

    webview.addEventListener('page-title-updated', (e) => {
      tab.title = e.title || tab.url;
      renderTabs();
    });

    webview.addEventListener('did-navigate', (e) => {
      tab.url = e.url;
      tab.certError = false;
      if (tab.id === activeTabId) {
        syncActiveTabUI();
      }
    });

    webview.addEventListener('did-navigate-in-page', (e) => {
      if (e.isMainFrame) {
        tab.url = e.url;
        if (tab.id === activeTabId) {
          syncActiveTabUI();
        }
      }
    });

    webview.addEventListener('did-fail-load', (e) => {
      if (e.errorCode !== -3) {
        if (e.errorCode === -200 || e.errorDescription.includes('CERT')) {
          tab.certError = true;
        }
        if (tab.modeId === 'anonymous' && e.errorDescription.includes('PROXY')) {
          showBanner('Mode Anonyme (Fail-Closed) : démon Tor local (127.0.0.1:9050/9150) non détecté. Aucune fuite vers Internet clair.');
        }
        if (tab.id === activeTabId) {
          syncActiveTabUI();
        }
      }
    });

    webviewsContainer.appendChild(webview);
    tabs.push(tab);
    switchTab(id);

    if (initialUrl) {
      await navigateTab(tab, initialUrl);
    }
    return tab;
  }

  function switchTab(tabId) {
    activeTabId = tabId;
    tabs.forEach((t) => {
      if (t.id === tabId) {
        t.webview.classList.remove('inactive');
      } else {
        t.webview.classList.add('inactive');
      }
    });
    renderTabs();
    syncActiveTabUI();
  }

  function closeTab(tabId) {
    const idx = tabs.findIndex((t) => t.id === tabId);
    if (idx === -1) return;
    const [removed] = tabs.splice(idx, 1);
    removed.webview.remove();

    if (tabs.length === 0) {
      createTab('standard');
      return;
    }
    if (activeTabId === tabId) {
      const next = tabs[Math.max(0, idx - 1)];
      switchTab(next.id);
    } else {
      renderTabs();
    }
  }

  function renderTabs() {
    tabsContainer.textContent = '';
    tabs.forEach((tab) => {
      const item = document.createElement('div');
      item.className = `tab-item${tab.id === activeTabId ? ' active' : ''}`;
      item.addEventListener('click', () => switchTab(tab.id));

      const dot = document.createElement('span');
      dot.className = `tab-dot dot-${tab.modeId}`;

      const title = document.createElement('span');
      title.className = 'tab-title';
      title.textContent = tab.url === 'about:blank' ? 'Accueil AegisOnion' : tab.title;

      const closeBtn = document.createElement('button');
      closeBtn.className = 'tab-close';
      closeBtn.textContent = '×';
      closeBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        closeTab(tab.id);
      });

      item.appendChild(dot);
      item.appendChild(title);
      item.appendChild(closeBtn);
      tabsContainer.appendChild(item);
    });
  }

  async function navigateTab(tab, rawInput) {
    const validation = await window.aegisAPI.validateUrl(rawInput, tab.modeId);
    if (!validation.valid) {
      showBanner(validation.reason || 'Navigation bloquée par la politique de sécurité.');
      return;
    }
    hideBanner();
    tab.url = validation.url;
    homeView.classList.add('hidden');
    tab.webview.src = validation.url;
    syncActiveTabUI();
  }

  async function syncActiveTabUI() {
    const tab = getActiveTab();
    if (!tab) return;

    const isHome = !tab.url || tab.url === 'about:blank';
    homeView.classList.toggle('hidden', !isHome);
    omniboxInput.value = isHome ? '' : tab.url;

    // Mode buttons
    document.querySelectorAll('.mode-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.mode === tab.modeId);
    });

    const modeInfo = modesConfig[tab.modeId];
    drawerModeDesc.textContent = modeInfo ? modeInfo.description : '';

    // TLS badge
    if (isHome) {
      tlsBadge.textContent = 'LOCAL';
      tlsBadge.className = 'tls-badge tls-neutral';
    } else if (tab.modeId === 'anonymous' || tab.url.includes('.onion')) {
      tlsBadge.textContent = 'TOR ONION';
      tlsBadge.className = 'tls-badge tls-tor';
    } else if (tab.url.startsWith('https://') && !tab.certError) {
      tlsBadge.textContent = 'HTTPS 🔒';
      tlsBadge.className = 'tls-badge tls-https';
    } else {
      tlsBadge.textContent = 'HTTP ⚠';
      tlsBadge.className = 'tls-badge tls-http';
    }

    // Stats & Risk
    const stats = await window.aegisAPI.getTabStats(tab.partition);
    shieldsCountEl.textContent = String(stats.blockedRequests || 0);
    statBlocked.textContent = String(stats.blockedRequests || 0);
    statHttps.textContent = String(stats.upgradedHttps || 0);
    statParams.textContent = String(stats.strippedParams || 0);
    toggleShields.checked = Boolean(stats.shieldsEnabled);

    blockedList.textContent = '';
    (stats.recentBlocked || []).forEach((entry) => {
      const li = document.createElement('li');
      li.textContent = `⛔ ${entry.host} (${entry.type})`;
      blockedList.appendChild(li);
    });

    const risk = await window.aegisAPI.computeRisk({
      url: isHome ? '' : tab.url,
      isHttps: tab.url.startsWith('https://'),
      blockedCount: stats.blockedRequests || 0,
      certError: tab.certError,
      modeId: tab.modeId
    });
    riskBadge.textContent = `Risque: ${risk.score}`;
    riskBadge.className = `risk-badge risk-${risk.level}`;
    riskDetailsText.textContent =
      risk.reasons && risk.reasons.length > 0 ? risk.reasons.join(' • ') : 'Aucune menace détectée.';
  }

  async function refreshTorStatus() {
    const status = await window.aegisAPI.getTorStatus();
    torStatusText.textContent = status.connected
      ? `✔ Connecté (${status.label}) — Circuit #${status.circuitGeneration}`
      : `⚠ ${status.label}`;
  }

  // Event listeners
  document.getElementById('btn-new-tab').addEventListener('click', () => createTab('standard'));
  document.getElementById('btn-back').addEventListener('click', () => {
    const tab = getActiveTab();
    if (tab && tab.webview.canGoBack()) tab.webview.goBack();
  });
  document.getElementById('btn-forward').addEventListener('click', () => {
    const tab = getActiveTab();
    if (tab && tab.webview.canGoForward()) tab.webview.goForward();
  });
  document.getElementById('btn-reload').addEventListener('click', () => {
    const tab = getActiveTab();
    if (tab && tab.url !== 'about:blank') tab.webview.reload();
  });
  document.getElementById('btn-home').addEventListener('click', () => {
    const tab = getActiveTab();
    if (tab) {
      tab.url = 'about:blank';
      tab.webview.src = 'about:blank';
      syncActiveTabUI();
    }
  });

  omniboxForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const tab = getActiveTab();
    if (tab && omniboxInput.value.trim()) {
      await navigateTab(tab, omniboxInput.value);
    }
  });

  document.querySelectorAll('.mode-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const targetMode = btn.dataset.mode;
      const tab = getActiveTab();
      const currentUrl = tab && tab.url !== 'about:blank' ? tab.url : null;
      // Pour garantir ZÉRO fuite inter-modes, un changement de mode ouvre un onglet dans la partition isolée cible
      await createTab(targetMode, currentUrl);
      if (targetMode === 'anonymous') {
        await refreshTorStatus();
      }
    });
  });

  document.querySelectorAll('.quick-card').forEach((card) => {
    card.addEventListener('click', async () => {
      const tab = getActiveTab();
      if (tab) {
        await navigateTab(tab, card.dataset.url);
      }
    });
  });

  document.getElementById('btn-shields').addEventListener('click', async () => {
    shieldsDrawer.classList.toggle('hidden');
    await syncActiveTabUI();
    await refreshTorStatus();
  });

  document.getElementById('btn-close-drawer').addEventListener('click', () => {
    shieldsDrawer.classList.add('hidden');
  });

  toggleShields.addEventListener('change', async () => {
    const tab = getActiveTab();
    if (tab) {
      await window.aegisAPI.setShieldsEnabled(tab.partition, toggleShields.checked);
      await syncActiveTabUI();
    }
  });

  document.getElementById('btn-check-tor').addEventListener('click', refreshTorStatus);

  document.getElementById('btn-purge-session').addEventListener('click', async () => {
    const tab = getActiveTab();
    if (tab) {
      await window.aegisAPI.purgePartition(tab.partition);
      showBanner(`Session purgée pour la partition ${tab.partition}.`);
      await syncActiveTabUI();
    }
  });

  document.getElementById('btn-new-identity').addEventListener('click', async () => {
    const res = await window.aegisAPI.rotateIdentity();
    showBanner(res.message || 'Identité anonyme renouvelée.');
    await refreshTorStatus();
    await syncActiveTabUI();
  });

  document.getElementById('status-banner-close').addEventListener('click', hideBanner);

  window.aegisAPI.onBlockedEvent(() => {
    syncActiveTabUI();
  });

  window.aegisAPI.onDownloadBlocked((data) => {
    showBanner(`🛡 ${data.reason} (${data.filename})`);
  });

  // Init
  (async function init() {
    modesConfig = await window.aegisAPI.getModes();
    await createTab('standard');
    await refreshTorStatus();
  })();
})();
