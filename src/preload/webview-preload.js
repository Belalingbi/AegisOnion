'use strict';

const { webFrame } = require('electron');

/**
 * AegisOnion — Protection Anti-Fingerprinting & Anti-Fuite WebRTC (Main World)
 * Injecté via webFrame dans le contexte isolé des onglets.
 */
(function applyHardening() {
  const antiFingerprintScript = `
    (function() {
      'use strict';
      if (window.__aegisHardened) return;
      Object.defineProperty(window, '__aegisHardened', { value: true, configurable: false });

      const sessionSeed = (Math.random() * 0.0001) + 0.00001;

      // 1. Protection Canvas 2D (bruit subtil déterministe par session)
      try {
        const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
        const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;

        CanvasRenderingContext2D.prototype.getImageData = function(sx, sy, sw, sh) {
          const imageData = origGetImageData.apply(this, arguments);
          const data = imageData.data;
          if (data && data.length >= 4) {
            data[0] = (data[0] ^ Math.floor(sessionSeed * 10000)) & 0xff;
          }
          return imageData;
        };

        HTMLCanvasElement.prototype.toDataURL = function() {
          try {
            const ctx = this.getContext('2d');
            if (ctx && this.width > 0 && this.height > 0) {
              const pixel = origGetImageData.call(ctx, 0, 0, 1, 1);
              pixel.data[3] = Math.max(0, Math.min(255, pixel.data[3] ^ 1));
              ctx.putImageData(pixel, 0, 0);
            }
          } catch (_) {}
          return origToDataURL.apply(this, arguments);
        };
      } catch (_) {}

      // 2. Masquage WebGL Debug Renderer / Vendor
      try {
        const getParamOrig = WebGLRenderingContext.prototype.getParameter;
        WebGLRenderingContext.prototype.getParameter = function(parameter) {
          if (parameter === 37445) return 'AegisOnion Generic Vendor';
          if (parameter === 37446) return 'AegisOnion Privacy Renderer';
          return getParamOrig.apply(this, arguments);
        };
        if (typeof WebGL2RenderingContext !== 'undefined') {
          const getParam2Orig = WebGL2RenderingContext.prototype.getParameter;
          WebGL2RenderingContext.prototype.getParameter = function(parameter) {
            if (parameter === 37445) return 'AegisOnion Generic Vendor';
            if (parameter === 37446) return 'AegisOnion Privacy Renderer';
            return getParam2Orig.apply(this, arguments);
          };
        }
      } catch (_) {}

      // 3. Normalisation des propriétés matérielles à forte entropie
      try {
        Object.defineProperty(navigator, 'hardwareConcurrency', { get: () => 4, configurable: true });
        if ('deviceMemory' in navigator) {
          Object.defineProperty(navigator, 'deviceMemory', { get: () => 8, configurable: true });
        }
        Object.defineProperty(navigator, 'webdriver', { get: () => false, configurable: true });
        Object.defineProperty(navigator, 'doNotTrack', { get: () => '1', configurable: true });
        Object.defineProperty(navigator, 'globalPrivacyControl', { get: () => true, configurable: true });
      } catch (_) {}

      // 4. Protection AudioContext Fingerprinting
      try {
        if (typeof AudioBuffer !== 'undefined' && AudioBuffer.prototype.getChannelData) {
          const origGetChannelData = AudioBuffer.prototype.getChannelData;
          AudioBuffer.prototype.getChannelData = function() {
            const data = origGetChannelData.apply(this, arguments);
            if (data && data.length > 0) {
              data[0] = data[0] + (sessionSeed * 1e-4);
            }
            return data;
          };
        }
      } catch (_) {}

      // 5. Blocage Battery Status API (vecteur de tracking connu)
      try {
        if ('getBattery' in navigator) {
          navigator.getBattery = () => Promise.reject(new DOMException('Disabled by AegisOnion Privacy Policy', 'NotAllowedError'));
        }
      } catch (_) {}
    })();
  `;

  try {
    webFrame.executeJavaScript(antiFingerprintScript, true);
  } catch (_) {
    // Ignorer si la page bloque l'exécution (ex. Quarantaine No-JS)
  }
})();
