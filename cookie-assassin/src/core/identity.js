/**
 * Cookie-Assassin - Fingerprint identity (shared core, dependency-free).
 *
 * Generates a stable, per-install spoofing identity and decides when it is safe
 * to contact the network. Nothing here performs I/O: the caller injects
 * `fetchImpl`, which makes the "no silent network call" behaviour testable.
 *
 * Privacy note: the previous build called https://api.ipify.org on every
 * navigation, which traded a fingerprinting extension for an IP leak. Network
 * egress is now explicit opt-in (rotation.rotateOnNetworkChange) and throttled.
 *
 * References
 *  - crypto.getRandomValues: https://developer.mozilla.org/docs/Web/API/Crypto/getRandomValues
 *  - Fetch:                  https://developer.mozilla.org/docs/Web/API/Fetch_API
 */
(function (root) {
  'use strict';

  /** Placeholder host used when no identity has been derived yet. */
  const UNKNOWN_HOST = 'unknown.host';

  /** Minimum gap between network identity checks (5 minutes). */
  const IP_CHECK_THROTTLE_MS = 5 * 60 * 1000;

  /** Hardware profiles picked pseudo-randomly but deterministically. */
  const HARDWARE_PROFILES = [
    { vendor: 'Intel Inc.', renderer: 'Intel(R) Iris(TM) Plus Graphics 640', cores: 4, memory: 8 },
    { vendor: 'Intel Inc.', renderer: 'Intel(R) UHD Graphics 620', cores: 8, memory: 8 },
    { vendor: 'AMD', renderer: 'AMD Radeon RX 560 Series', cores: 8, memory: 16 },
    { vendor: 'Google Inc. (NVIDIA)', renderer: 'ANGLE (NVIDIA, NVIDIA GeForce GTX 1650 Direct3D11)', cores: 12, memory: 8 },
    { vendor: 'Apple Inc.', renderer: 'Apple M1', cores: 8, memory: 16 }
  ];

  /**
   * FNV-1a 32-bit hash. Small, fast, dependency-free and stable across engines.
   * @param {string} input
   * @returns {number} unsigned 32-bit value
   */
  function hashString(input) {
    const str = String(input == null ? '' : input);
    let hash = 0x811c9dc5;
    for (let i = 0; i < str.length; i += 1) {
      hash ^= str.charCodeAt(i);
      hash = Math.imul(hash, 0x01000193);
    }
    return hash >>> 0;
  }

  /**
   * Hex-encode bytes.
   * @param {Uint8Array} bytes
   * @returns {string}
   */
  function bytesToHex(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i += 1) {
      out += bytes[i].toString(16).padStart(2, '0');
    }
    return out;
  }

  /**
   * Build a new install identity from 16 random bytes.
   * @param {Uint8Array} [randomSource]
   * @returns {{seed:string, hardwareIndex:number, profile:object}}
   */
  function createIdentity(randomSource) {
    const source = randomSource instanceof Uint8Array && randomSource.length === 16 ? randomSource : null;
    if (!source) throw new TypeError('createIdentity expects 16 random bytes');
    const seed = bytesToHex(source);
    const hardwareIndex = hashString(seed) % HARDWARE_PROFILES.length;
    return { seed, hardwareIndex, profile: HARDWARE_PROFILES[hardwareIndex] };
  }

  /**
   * Re-derive the spoofed identity exposed to page scripts.
   *
   * `locked` is true on high-trust / session pages: there we present a plain
   * Chrome UA and no hardware claims, because a broken bank page is worse than
   * a fingerprint. An unknown host is treated as locked.
   *
   * @param {{seed?:string, timestamp?:number, locked?:boolean}} input
   * @returns {object}
   */
  function deriveIdentity(input) {
    const opts = input || {};
    const seed = typeof opts.seed === 'string' && opts.seed ? opts.seed : '';
    const locked = opts.locked !== false;
    const ts = Number.isFinite(opts.timestamp) ? opts.timestamp : Date.now();
    const h = hashString(seed + '|' + Math.floor(ts / 86400000));

    if (locked) {
      return {
        version: 1,
        locked: true,
        userAgent: '',
        platform: '',
        vendor: '',
        renderer: '',
        cores: 0,
        memory: 0
      };
    }

    const profile = HARDWARE_PROFILES[h % HARDWARE_PROFILES.length];
    return {
      version: 1,
      locked: false,
      userAgent:
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36',
      platform: 'Win32',
      vendor: profile.vendor,
      renderer: profile.renderer,
      cores: profile.cores,
      memory: profile.memory
    };
  }

  /**
   * Decide whether the extension may spend a request on an IP check.
   * @param {{lastCheck?:number, now?:number, enabled?:boolean}} input
   * @returns {boolean}
   */
  function shouldCheckIp(input) {
    const opts = input || {};
    if (opts.enabled !== true) return false;
    const now = Number.isFinite(opts.now) ? opts.now : Date.now();
    const last = Number.isFinite(opts.lastCheck) ? opts.lastCheck : 0;
    return now - last >= IP_CHECK_THROTTLE_MS;
  }

  root.CA = root.CA || {};
  root.CA.identity = {
    UNKNOWN_HOST,
    IP_CHECK_THROTTLE_MS,
    HARDWARE_PROFILES,
    hashString,
    bytesToHex,
    createIdentity,
    deriveIdentity,
    shouldCheckIp
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
