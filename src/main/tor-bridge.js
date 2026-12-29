'use strict';

const net = require('net');

/**
 * AegisOnion — Pont Tor & Contrôleur de Circuit Anonyme
 * Gère la détection du démon Tor local (SOCKS5h 9050/9150),
 * la configuration proxy fail-closed et la rotation d'identité (NEWNYM).
 */

const TOR_SOCKS_CANDIDATES = [
  { host: '127.0.0.1', port: 9050, controlPort: 9051, label: 'Tor Daemon (9050)' },
  { host: '127.0.0.1', port: 9150, controlPort: 9151, label: 'Tor Browser Bundle (9150)' }
];

function probeTcpPort(host, port, timeoutMs = 800) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;

    const finish = (ok) => {
      if (!settled) {
        settled = true;
        socket.destroy();
        resolve(ok);
      }
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => finish(true));
    socket.once('timeout', () => finish(false));
    socket.once('error', () => finish(false));
    socket.connect(port, host);
  });
}

class TorBridge {
  constructor() {
    this.activeEndpoint = null;
    this.lastCheckedAt = null;
    this.circuitGeneration = 1;
  }

  /**
   * Détecte si un démon Tor SOCKS5h local est actif.
   */
  async detectTorDaemon() {
    for (const candidate of TOR_SOCKS_CANDIDATES) {
      const reachable = await probeTcpPort(candidate.host, candidate.port);
      if (reachable) {
        this.activeEndpoint = candidate;
        this.lastCheckedAt = new Date().toISOString();
        return {
          connected: true,
          host: candidate.host,
          port: candidate.port,
          controlPort: candidate.controlPort,
          label: candidate.label,
          circuitGeneration: this.circuitGeneration,
          checkedAt: this.lastCheckedAt
        };
      }
    }

    this.activeEndpoint = null;
    this.lastCheckedAt = new Date().toISOString();
    return {
      connected: false,
      host: '127.0.0.1',
      port: 9050,
      controlPort: 9051,
      label: 'Tor non détecté (Mode Fail-Closed actif)',
      circuitGeneration: this.circuitGeneration,
      checkedAt: this.lastCheckedAt
    };
  }

  /**
   * Retourne la configuration proxy SOCKS5h pour Electron session.setProxy().
   * En mode fail-closed, pointe toujours vers SOCKS5h sans aucun fallback clair.
   */
  getSocks5hProxyConfig() {
    const host = this.activeEndpoint ? this.activeEndpoint.host : '127.0.0.1';
    const port = this.activeEndpoint ? this.activeEndpoint.port : 9050;
    return {
      mode: 'fixed_servers',
      proxyRules: `socks5://${host}:${port}`,
      proxyBypassRules: '' // ZÉRO bypass : aucune fuite directe possible
    };
  }

  /**
   * Tente d'envoyer SIGNAL NEWNYM au ControlPort Tor (si accessible sans auth ou cookie).
   */
  async requestNewNym() {
    this.circuitGeneration += 1;
    const target = this.activeEndpoint || TOR_SOCKS_CANDIDATES[0];
    const controlOpen = await probeTcpPort(target.host, target.controlPort, 600);
    if (!controlOpen) {
      return {
        rotated: false,
        sessionPurged: true,
        circuitGeneration: this.circuitGeneration,
        message: 'Session anonyme purgée. ControlPort Tor non accessible pour NEWNYM.'
      };
    }

    return new Promise((resolve) => {
      const socket = new net.Socket();
      let buffer = '';
      let done = false;

      const finish = (rotated, message) => {
        if (!done) {
          done = true;
          socket.destroy();
          resolve({
            rotated,
            sessionPurged: true,
            circuitGeneration: this.circuitGeneration,
            message
          });
        }
      };

      socket.setTimeout(1200);
      socket.once('timeout', () => finish(false, 'Timeout ControlPort Tor ; session purgée localement.'));
      socket.once('error', () => finish(false, 'Erreur ControlPort Tor ; session purgée localement.'));

      socket.connect(target.controlPort, target.host, () => {
        socket.write('AUTHENTICATE\r\nSIGNAL NEWNYM\r\nQUIT\r\n');
      });

      socket.on('data', (chunk) => {
        buffer += chunk.toString('utf8');
        if (buffer.includes('250 OK')) {
          finish(true, 'Nouveau circuit Tor (NEWNYM) et purge de session effectués.');
        } else if (buffer.includes('515') || buffer.includes('514')) {
          finish(false, 'ControlPort protégé par mot de passe/cookie ; session purgée localement.');
        }
      });
    });
  }
}

module.exports = {
  TorBridge,
  TOR_SOCKS_CANDIDATES,
  probeTcpPort
};
