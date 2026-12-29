export const SECURITY_LEVELS = Object.freeze(['standard', 'safer', 'safest']);

export async function getSecurityLevel() {
  const { securityLevel = 'safer' } = await chrome.storage.local.get('securityLevel');
  return SECURITY_LEVELS.includes(securityLevel) ? securityLevel : 'safer';
}

export async function setSecurityLevel(level) {
  if (!SECURITY_LEVELS.includes(level)) {
    throw new Error(`Niveau de sécurité invalide : ${level}`);
  }
  await chrome.storage.local.set({ securityLevel: level });
  await chrome.declarativeNetRequest.updateEnabledRulesets({
    enableRulesetIds: ['blocklist_core']
  });
  return level;
}

export async function applyWebRTCPolicy() {
  if (chrome.privacy && chrome.privacy.network && chrome.privacy.network.webRTCIPHandlingPolicy) {
    await chrome.privacy.network.webRTCIPHandlingPolicy.set({
      value: 'disable_non_proxied_udp'
    });
  }
}
