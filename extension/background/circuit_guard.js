const NATIVE_HOST_NAME = 'org.cyberanonymat.aegisonion';
const ALLOWED_ACTIONS = new Set(['GET_CIRCUIT_STATUS', 'ROTATE_IDENTITY', 'SET_SECURITY_LEVEL']);

/**
 * Envoie une commande strictement validée au Native Host (jamais exposée aux pages web).
 */
export async function sendNativeCommand(action, payload = {}) {
  if (!ALLOWED_ACTIONS.has(action)) {
    throw new Error(`Action Native Messaging non autorisée : ${action}`);
  }

  const hasPermission = await chrome.permissions.contains({ permissions: ['nativeMessaging'] });
  if (!hasPermission) {
    return {
      ok: false,
      offlineFallback: true,
      action,
      message: 'Permission nativeMessaging non accordée ; mode autonome extension actif.'
    };
  }

  return new Promise((resolve) => {
    chrome.runtime.sendNativeMessage(NATIVE_HOST_NAME, { action, payload }, (response) => {
      if (chrome.runtime.lastError) {
        resolve({
          ok: false,
          error: chrome.runtime.lastError.message
        });
        return;
      }
      resolve(response || { ok: false, error: 'Réponse vide du Native Host' });
    });
  });
}
