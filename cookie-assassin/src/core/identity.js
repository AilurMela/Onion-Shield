/**
 * Cookie-Assassin - Identity fragmentation model (shared core, dependency-free).
 *
 * An "identity" is a seed plus ONE internally consistent hardware profile. The
 * seed is the only randomness; the profile is derived from it, so a single
 * identity can never expose an impossible combination (e.g. 64 GB of RAM behind
 * a decade-old GPU), which would itself be a fingerprint.
 *
 * Randomness is injected so the model is deterministic under test.
 *
 * References
 *  - crypto.getRandomValues: https://developer.mozilla.org/docs/Web/API/Crypto/getRandomValues
 *  - Navigator.hardwareConcurrency: https://developer.mozilla.org/docs/Web/API/Navigator/hardwareConcurrency
 *  - Navigator.deviceMemory: https://developer.mozilla.org/docs/Web/API/Navigator/deviceMemory
 */
(function (root) {
  'use strict';

  /** Realistic, internally consistent hardware profiles. */
  const HARDWARE_PROFILES = Object.freeze([
    Object.freeze({
      cores: 4,
      memoryGB: 4,
      vendor: 'Google Inc. (Intel)',
      renderer: 'ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)'
    }),
    Object.freeze({
      cores: 8,
      memoryGB: 8,
      vendor: 'Google Inc. (Intel)',
      renderer: 'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)'
    }),
    Object.freeze({
      cores: 8,
      memoryGB: 16,
      vendor: 'Google Inc. (Apple)',
      renderer: 'ANGLE (Apple, Apple M1, OpenGL 4.1)'
    }),
    Object.freeze({
      cores: 12,
      memoryGB: 16,
      vendor: 'Google Inc. (NVIDIA)',
      renderer: 'ANGLE (NVIDIA, NVIDIA GeForce GTX 1660 Ti Direct3D11 vs_5_0 ps_5_0, D3D11)'
    }),
    Object.freeze({
      cores: 16,
      memoryGB: 32,
      vendor: 'Google Inc. (AMD)',
      renderer: 'ANGLE (AMD, AMD Radeon RX 6800 Direct3D11 vs_5_0 ps_5_0, D3D11)'
    })
  ]);

  const SEED_BYTES = 16;
  const SEED_PATTERN = /^[0-9a-f]{32}$/;
  /** Public-IP re-checks are throttled to once every 5 minutes per session. */
  const IP_CHECK_THROTTLE_MS = 5 * 60 * 1000;

  /**
   * Stable 32-bit FNV-1a style hash. Unsigned result, so it is safe to use as a
   * modulo operand on every platform.
   * @param {string} input
   * @returns {number}
   */
  function hashString(input) {
    const str = String(input == null ? '' : input);
    let hash = 0x811c9dc5;
    for (let i = 0; i < str.length; i++) {
      hash ^= str.charCodeAt(i);
      hash = Math.imul(hash, 0x01000193) >>> 0;
    }
    return hash >>> 0;
  }

  /**
   * @param {string} seed 32 lowercase hex characters.
   * @param {Array<object>} [profiles]
   * @returns {object} hardware profile
   */
  function selectProfile(seed, profiles) {
    const pool = Array.isArray(profiles) && profiles.length ? profiles : HARDWARE_PROFILES;
    return pool[hashString(seed) % pool.length];
  }

  /**
   * @param {ArrayLike<number>} bytes Any indexable byte sequence.
   * @returns {string} lowercase hex
   */
  function bytesToHex(bytes) {
    let out = '';
    for (let i = 0; i < bytes.length; i++) {
      const value = Number(bytes[i]);
      out += (Number.isFinite(value) ? value : 0).toString(16).padStart(2, '0');
    }
    return out;
  }

  /**
   * Build a fresh identity.
   * @param {() => ArrayLike<number>} randomBytes Injected CSPRNG wrapper.
   * @param {number} [now]
   * @returns {{seed:string, profileIndex:number, profile:object, createdAt:number}}
   */
  function createIdentity(randomBytes, now) {
    const bytes = randomBytes();
    // Structural validation rather than instanceof: the injected generator may
    // come from another realm (tests, workers).
    if (!bytes || typeof bytes.length !== 'number' || bytes.length !== SEED_BYTES) {
      throw new Error('randomBytes must return exactly ' + SEED_BYTES + ' bytes');
    }
    for (let i = 0; i < SEED_BYTES; i++) {
      const value = Number(bytes[i]);
      if (!Number.isFinite(value) || value < 0 || value > 255) {
        throw new Error('randomBytes returned a non-byte value at index ' + i);
      }
    }
    const seed = bytesToHex(bytes);
    const profile = selectProfile(seed);
    return {
      seed,
      profileIndex: HARDWARE_PROFILES.indexOf(profile),
      profile,
      createdAt: Number.isFinite(now) ? now : Date.now()
    };
  }

  /**
   * Decide whether the identity must be rotated because the network changed.
   * Pure: the caller persists the returned identity.
   *
   * @param {object|null} identity
   * @param {string|null} ipHash   Hash of the current public IP, null if unknown.
   * @param {number} now
   * @param {number} [lastCheck]   Timestamp of the previous check this session.
   * @returns {{rotate:boolean, checked:boolean, ipHash:string|null}}
   */
  function planIpRotation(identity, ipHash, now, lastCheck) {
    const previousCheck = Number.isFinite(lastCheck) ? lastCheck : 0;
    const elapsed = now - previousCheck;
    if (!ipHash) return { rotate: false, checked: false, ipHash: null };
    if (elapsed >= 0 && elapsed < IP_CHECK_THROTTLE_MS) return { rotate: false, checked: false, ipHash };
    if (!identity) return { rotate: false, checked: true, ipHash };
    if (identity.ipHash && identity.ipHash !== ipHash) return { rotate: true, checked: true, ipHash };
    return { rotate: false, checked: true, ipHash };
  }

  /**
   * @param {unknown} seed
   * @returns {boolean}
   */
  function isValidSeed(seed) {
    return typeof seed === 'string' && SEED_PATTERN.test(seed);
  }

  root.CA = root.CA || {};
  root.CA.identity = {
    HARDWARE_PROFILES,
    IP_CHECK_THROTTLE_MS,
    hashString,
    selectProfile,
    bytesToHex,
    createIdentity,
    planIpRotation,
    isValidSeed
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
