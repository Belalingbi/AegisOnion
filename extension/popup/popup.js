'use strict';

const levelSelect = document.getElementById('security-level');
const circuitStatus = document.getElementById('circuit-status');
const btnRotate = document.getElementById('btn-rotate');
const feedback = document.getElementById('feedback');

async function loadState() {
  const res = await chrome.runtime.sendMessage({ type: 'GET_STATE' });
  if (res && res.ok) {
    levelSelect.value = res.securityLevel || 'safer';
    circuitStatus.textContent = res.circuit?.connected ? 'Connecté (Tor)' : 'Autonome / Local';
  }
}

levelSelect.addEventListener('change', async () => {
  const res = await chrome.runtime.sendMessage({
    type: 'SET_SECURITY_LEVEL',
    level: levelSelect.value
  });
  feedback.textContent = res?.ok ? `Niveau appliqué : ${res.securityLevel}` : (res?.error || 'Erreur');
});

btnRotate.addEventListener('click', async () => {
  const res = await chrome.runtime.sendMessage({ type: 'ROTATE_IDENTITY' });
  feedback.textContent = res?.ok ? (res.result?.message || 'Identité renouvelée') : (res?.error || 'Erreur');
});

loadState();
