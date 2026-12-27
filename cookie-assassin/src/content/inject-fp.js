/**
 * Cookie-Assassin - Fingerprint surface hardening (MAIN world, document_start).
 *
 * Installed before any page script runs, so a fingerprinter never observes the
 * unpatched API. Every hook is a no-op until the service worker publishes the
 * identity for this navigation, which carries the resolved trust tier:
 *
 *   locked === true   high-trust / logged-in -> return the real value untouched
 *   locked === false  fragmented -> seed-derived hardware + subtle noise
 *
 * Trust is decided exclusively from the injected identity. There is no static
 * hostname allow-list in the page: a look-alike domain can therefore never
 * promote itself to high-trust by reusing part of a bank's name.
 *
 * References
 *  - Navigator.hardwareConcurrency: https://developer.mozilla.org/docs/Web/API/Navigator/hardwareConcurrency
 *  - Navigator.deviceMemory:        https://developer.mozilla.org/docs/Web/API/Navigator/deviceMemory
 *  - CanvasRenderingContext2D.getImageData: https://developer.mozilla.org/docs/Web/API/CanvasRenderingContext2D/getImageData
 *  - HTMLCanvasElement.toDataURL:   https://developer.mozilla.org/docs/Web/API/HTMLCanvasElement/toDataURL
 *  - WebGLRenderingContext.getParameter: https://developer.mozilla.org/docs/Web/API/WebGLRenderingContext/getParameter
 *  - AnalyserNode:                  https://developer.mozilla.org/docs/Web/API/AnalyserNode
 *  - RTCPeerConnection:             https://developer.mozilla.org/docs/Web/API/RTCPeerConnection
 */
(function () {
  'use strict';

  /** WebGL enum values (documented in the WebGL and MDN references above). */
  const GL_VENDOR = 0x1f00;
  const GL_RENDERER = 0x1f01;
  const GL_UNMASKED_VENDOR = 0x9245;
  const GL_UNMASKED_RENDERER = 0x9246;

  /** Keep the pixel loops cheap: skip canvases above this many pixels. */
  const MAX_NOISE_PIXELS = 4000000;
  /** Chance that any single pixel is nudged, per sampled pixel. */
  const NOISE_RATE = 0.03;

  function identity() {
    return window.__caIdentity__ || null;
  }

  function isFragmenting() {
    const id = identity();
    return !!(id && id.locked === false && id.profile);
  }

  function activeProfile() {
    const id = identity();
    return id && id.locked === false && id.profile ? id.profile : null;
  }

  function nudge() {
    const roll = Math.random();
    if (roll < 1 / 3) return -1;
    if (roll > 2 / 3) return 1;
    return 0;
  }

  function clampByte(value) {
    return value < 0 ? 0 : value > 255 ? 255 : value;
  }

  /**
   * Add sparse +/-1 noise to an ImageData copy. The real canvas is never
   * mutated, so screenshots and downloads still show exactly what the user sees.
   * @param {ImageData} image
   */
  function addNoise(image) {
    if (!image || !image.data) return;
    const pixels = image.width * image.height;
    if (pixels <= 0 || pixels > MAX_NOISE_PIXELS) return;
    const data = image.data;
    for (let i = 0; i < data.length; i += 4) {
      if (Math.random() >= NOISE_RATE) continue;
      data[i] = clampByte(data[i] + nudge());
      data[i + 1] = clampByte(data[i + 1] + nudge());
      data[i + 2] = clampByte(data[i + 2] + nudge());
    }
  }

  // ---- Hardware ------------------------------------------------------------
  function patchHardware() {
    const proto = window.Navigator && Navigator.prototype;
    if (!proto) return;

    try {
      const original = Object.getOwnPropertyDescriptor(proto, 'hardwareConcurrency');
      Object.defineProperty(proto, 'hardwareConcurrency', {
        configurable: true,
        enumerable: true,
        get: function getHardwareConcurrency() {
          const profile = activeProfile();
          if (profile && profile.cores) return profile.cores;
          if (original && original.get) return original.get.call(this);
          return original ? original.value : undefined;
        }
      });
    } catch (err) {
      /* non-configurable in this engine */
    }

    try {
      const original = Object.getOwnPropertyDescriptor(proto, 'deviceMemory');
      if (!original) return;
      Object.defineProperty(proto, 'deviceMemory', {
        configurable: true,
        enumerable: true,
        get: function getDeviceMemory() {
          const profile = activeProfile();
          if (profile && profile.memoryGB) return profile.memoryGB;
          if (original.get) return original.get.call(this);
          return original.value;
        }
      });
    } catch (err) {
      /* non-configurable in this engine */
    }
  }

  // ---- Canvas --------------------------------------------------------------
  function patchCanvas() {
    const contextProto = window.CanvasRenderingContext2D && CanvasRenderingContext2D.prototype;
    if (contextProto && typeof contextProto.getImageData === 'function') {
      const originalGetImageData = contextProto.getImageData;
      contextProto.getImageData = function getImageData() {
        const image = originalGetImageData.apply(this, arguments);
        if (isFragmenting()) {
          try {
            addNoise(image);
          } catch (err) {
            /* detached buffer */
          }
        }
        return image;
      };
    }

    const canvasProto = window.HTMLCanvasElement && HTMLCanvasElement.prototype;
    if (!canvasProto) return;

    const noisyCopy = (canvas) => {
      try {
        const width = canvas.width;
        const height = canvas.height;
        if (!width || !height || width * height > MAX_NOISE_PIXELS) return null;
        const copy = document.createElement('canvas');
        copy.width = width;
        copy.height = height;
        const context = copy.getContext('2d');
        if (!context) return null;
        context.drawImage(canvas, 0, 0);
        const image = context.getImageData(0, 0, width, height);
        addNoise(image);
        context.putImageData(image, 0, 0);
        return copy;
      } catch (err) {
        // Tainted canvas (cross-origin pixels): fall back to the real element.
        return null;
      }
    };

    if (typeof canvasProto.toDataURL === 'function') {
      const originalToDataURL = canvasProto.toDataURL;
      canvasProto.toDataURL = function toDataURL() {
        const target = isFragmenting() ? noisyCopy(this) || this : this;
        return originalToDataURL.apply(target, arguments);
      };
    }

    if (typeof canvasProto.toBlob === 'function') {
      const originalToBlob = canvasProto.toBlob;
      canvasProto.toBlob = function toBlob(callback) {
        const target = isFragmenting() ? noisyCopy(this) || this : this;
        return originalToBlob.apply(target, arguments);
      };
    }
  }

  // ---- WebGL ---------------------------------------------------------------
  function patchWebGl() {
    const prototypes = [];
    if (window.WebGLRenderingContext) prototypes.push(WebGLRenderingContext.prototype);
    if (window.WebGL2RenderingContext) prototypes.push(WebGL2RenderingContext.prototype);

    for (const proto of prototypes) {
      if (!proto || typeof proto.getParameter !== 'function') continue;
      const original = proto.getParameter;
      proto.getParameter = function getParameter(parameter) {
        const profile = activeProfile();
        if (profile) {
          if (parameter === GL_UNMASKED_RENDERER || parameter === GL_RENDERER) return profile.renderer;
          if (parameter === GL_UNMASKED_VENDOR || parameter === GL_VENDOR) return profile.vendor;
        }
        return original.call(this, parameter);
      };
    }
  }

  // ---- Web Audio -----------------------------------------------------------
  function patchAudio() {
    const proto = window.AnalyserNode && AnalyserNode.prototype;
    if (!proto) return;
    const methods = ['getFloatFrequencyData', 'getByteFrequencyData', 'getFloatTimeDomainData', 'getByteTimeDomainData'];

    for (const method of methods) {
      if (typeof proto[method] !== 'function') continue;
      const original = proto[method];
      proto[method] = function analyse(array) {
        original.call(this, array);
        if (!isFragmenting() || !array || typeof array.length !== 'number') return;
        try {
          // Touch a sparse subset: enough to change the hash, cheap enough to keep
          // animation frames alive.
          for (let i = 0; i < array.length; i += 97) array[i] = (array[i] || 0) + nudge();
        } catch (err) {
          /* read-only buffer */
        }
      };
    }
  }

  // ---- WebRTC: drop candidates that would leak a local address ------------
  function isPrivateAddress(candidate) {
    const text = String(candidate || '');
    const ipv4 = text.match(/(\d{1,3}(?:\.\d{1,3}){3})/);
    if (ipv4) {
      const ip = ipv4[1];
      return (
        /^(?:0|10|127)\./.test(ip) ||
        /^192\.168\./.test(ip) ||
        /^169\.254\./.test(ip) ||
        /^100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip) ||
        /^172\.(?:1[6-9]|2\d|3[01])\./.test(ip)
      );
    }
    return /(^|[\s:])(::1|fe80:|fc00:|fd00:)/i.test(text) || /\.local\b/i.test(text);
  }

  function patchWebRtc() {
    const Original = window.RTCPeerConnection;
    if (typeof Original !== 'function') return;

    const filterCandidate = (listener) => function guardedIceCandidate(event) {
      const candidate = event && event.candidate;
      if (isFragmenting() && candidate && candidate.candidate && isPrivateAddress(candidate.candidate)) {
        return undefined; // swallow the local-address candidate
      }
      return listener.call(this, event);
    };

    const Guarded = function GuardedRTCPeerConnection(config, constraints) {
      const connection = new Original(config, constraints);

      const addEventListener = connection.addEventListener.bind(connection);
      connection.addEventListener = function guardedAddEventListener(type, listener, options) {
        if (type === 'icecandidate' && typeof listener === 'function') {
          return addEventListener(type, filterCandidate(listener), options);
        }
        return addEventListener(type, listener, options);
      };

      try {
        const descriptor = Object.getOwnPropertyDescriptor(Original.prototype, 'onicecandidate');
        if (descriptor && typeof descriptor.set === 'function') {
          Object.defineProperty(connection, 'onicecandidate', {
            configurable: true,
            get: () => descriptor.get.call(connection),
            set: (handler) => {
              descriptor.set.call(connection, typeof handler === 'function' ? filterCandidate(handler) : handler);
            }
          });
        }
      } catch (err) {
        /* accessor unavailable */
      }

      return connection;
    };

    Guarded.prototype = Original.prototype;
    try {
      Object.setPrototypeOf(Guarded, Original); // inherit generateCertificate()
    } catch (err) {
      /* ignore */
    }
    window.RTCPeerConnection = Guarded;
  }

  patchHardware();
  patchCanvas();
  patchWebGl();
  patchAudio();
  patchWebRtc();
})();
