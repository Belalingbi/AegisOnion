(function () {
  'use strict';
  if (window.__cyberAnonymatProtected) return;
  Object.defineProperty(window, '__cyberAnonymatProtected', { value: true, configurable: false });

  // Canvas 2D : bruit déterministe léger
  try {
    const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
    const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;

    HTMLCanvasElement.prototype.toDataURL = function () {
      try {
        const ctx = this.getContext('2d');
        if (ctx && this.width > 0 && this.height > 0) {
          const px = origGetImageData.call(ctx, 0, 0, 1, 1);
          px.data[3] = px.data[3] ^ 1;
          ctx.putImageData(px, 0, 0);
        }
      } catch (_) {}
      return origToDataURL.apply(this, arguments);
    };
  } catch (_) {}

  // Masquage WebGL debug info
  try {
    const origGetParameter = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = function (param) {
      if (param === 37445) return 'CyberAnonymat Masked Vendor';
      if (param === 37446) return 'CyberAnonymat Masked Renderer';
      return origGetParameter.apply(this, arguments);
    };
  } catch (_) {}

  // Bornage hardwareConcurrency
  try {
    Object.defineProperty(navigator, 'hardwareConcurrency', { get: () => 4, configurable: true });
    Object.defineProperty(navigator, 'globalPrivacyControl', { get: () => true, configurable: true });
  } catch (_) {}
})();
