'use strict';

const { contextBridge, ipcRenderer } = require('electron');

/**
 * AegisOnion — Preload de l'interface navigateur (Moindre privilège)
 * Expose uniquement les actions IPC strictement validées.
 */
contextBridge.exposeInMainWorld('aegisAPI', {
  getModes: () => ipcRenderer.invoke('aegis:get-modes'),
  validateUrl: (rawUrl, modeId) => ipcRenderer.invoke('aegis:validate-url', { rawUrl, modeId }),
  configurePartition: (modeId, containerId) =>
    ipcRenderer.invoke('aegis:configure-partition', { modeId, containerId }),
  getTorStatus: () => ipcRenderer.invoke('aegis:tor-status'),
  rotateIdentity: () => ipcRenderer.invoke('aegis:rotate-identity'),
  purgePartition: (partition) => ipcRenderer.invoke('aegis:purge-partition', { partition }),
  getTabStats: (partition) => ipcRenderer.invoke('aegis:get-stats', { partition }),
  computeRisk: (payload) => ipcRenderer.invoke('aegis:compute-risk', payload),
  setShieldsEnabled: (partition, enabled) =>
    ipcRenderer.invoke('aegis:set-shields', { partition, enabled }),
  onBlockedEvent: (callback) => {
    const listener = (_event, data) => callback(data);
    ipcRenderer.on('aegis:blocked-request', listener);
    return () => ipcRenderer.removeListener('aegis:blocked-request', listener);
  },
  onDownloadBlocked: (callback) => {
    const listener = (_event, data) => callback(data);
    ipcRenderer.on('aegis:download-blocked', listener);
    return () => ipcRenderer.removeListener('aegis:download-blocked', listener);
  }
});
