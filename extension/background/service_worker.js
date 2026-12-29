import { getSecurityLevel, setSecurityLevel, applyWebRTCPolicy } from './rules_engine.js';
import { sendNativeCommand } from './circuit_guard.js';

chrome.runtime.onInstalled.addListener(async () => {
  await setSecurityLevel('safer');
  await applyWebRTCPolicy();
});

// Seul le popup ou les pages internes de l'extension peuvent piloter le service_worker
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!sender || sender.id !== chrome.runtime.id) {
    sendResponse({ ok: false, error: 'Origine non autorisée' });
    return false;
  }

  (async () => {
    switch (message?.type) {
      case 'GET_STATE': {
        const level = await getSecurityLevel();
        const circuit = await sendNativeCommand('GET_CIRCUIT_STATUS');
        sendResponse({ ok: true, securityLevel: level, circuit });
        break;
      }
      case 'SET_SECURITY_LEVEL': {
        const level = await setSecurityLevel(message.level);
        await sendNativeCommand('SET_SECURITY_LEVEL', { level });
        sendResponse({ ok: true, securityLevel: level });
        break;
      }
      case 'ROTATE_IDENTITY': {
        const result = await sendNativeCommand('ROTATE_IDENTITY');
        sendResponse({ ok: true, result });
        break;
      }
      default:
        sendResponse({ ok: false, error: 'Message inconnu' });
    }
  })().catch((err) => {
    sendResponse({ ok: false, error: err.message });
  });

  return true;
});
