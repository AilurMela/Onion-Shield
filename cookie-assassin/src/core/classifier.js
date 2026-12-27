/**
 * Cookie-Assassin - Privacy scoring classifier (shared core, dependency-free).
 *
 * Pure functions only: no chrome.*, no DOM, no timers. The same code grades
 * cookies in the popup and web-storage keys in the page, so a key can never be
 * graded differently by the two surfaces.
 *
 * Tracks
 *  1. assets   - behavioural state the user cares about (cart, draft, auth).
 *                Score 0, locked: never auto-deleted.
 *  2. privacy  - identifiers and tracking residue. Scored 0-100.
 *  3. junk     - stale / oversized leftovers. Score 40.
 *
 * Design rules
 *  - Deleting a cookie must never be the default outcome of a heuristic, so
 *    anything that merely *looks* random is capped below the auto-clean
 *    threshold unless it also looks like an opaque machine identifier.
 *  - Every text input is length-capped before parsing or scanning; one hostile
 *    30 MB localStorage value must not freeze the renderer.
 *
 * References
 *  - storage limits: https://developer.mozilla.org/docs/Web/API/Window/localStorage
 *  - entropy:        https://developer.mozilla.org/docs/Web/API/Crypto/getRandomValues
 */
(function (root) {
  'use strict';

  const CONFIG = Object.freeze({
    /** Bytes: never JSON.parse a value larger than this. */
    jsonParseCap: 50000,
    /** Characters: cap for entropy / substring scanning. */
    maxScanLen: 50000,
    /** Characters: a value this large is junk, not user state. */
    oversizeThreshold: 5000,
    /** Shannon entropy (bits per symbol) above which a value looks random. */
    entropyThreshold: 3.8,
    /** Minimum length before entropy is meaningful. */
    entropyMinLen: 24,
    /** Anything older than this is stale junk (365 days). */
    staleAgeMs: 31536000000,
    /** Score at or above which an item is presented as a privacy threat. */
    privacyFloor: 40,
    /** Score at or above which the service worker may auto-delete. */
    autoCleanThreshold: 70,
    /** Score used for junk items. */
    junkScore: 40
  });

  // ---- Track 1: behavioural asset keywords ---------------------------------
  const ASSET_KEYWORDS = Object.freeze([
    'auth',
    'token',
    'user',
    'cart',
    'basket',
    'history',
    'draft',
    'recent',
    'playlist',
    'theme',
    'session',
    'prefs',
    'settings',
    'locale'
  ]);

  // JSON keys that prove a value is application state, not a tracker payload.
  const STRUCTURAL_KEYS = Object.freeze(['url', 'title', 'productid', 'orderid', 'sku', 'price', 'currency']);

  // ---- Track 2: tracking patterns and sensitive payloads -------------------
  const PRIVACY_KEY_PATTERNS = Object.freeze([
    '_ga',
    'utm_',
    'gclid',
    'fbclid',
    'msclkid',
    'muid',
    'anid',
    'track',
    'uid',
    'visitor',
    'deviceid',
    'fingerprint'
  ]);
  const SENSITIVE_VALUE_TERMS = Object.freeze(['latitude', 'longitude', 'geolocation', 'gps']);

  // ---- Track 3: junk markers ----------------------------------------------
  const JUNK_KEY_MARKERS = Object.freeze(['-old', '_old', '.old', 'v1', 'backup', 'tmp', 'deprecated']);

  /** Base64-ish / hex-ish opaque token: no whitespace, token charset only. */
  const OPAQUE_TOKEN = /^[A-Za-z0-9+/=_.:-]{16,}$/;
  /** Compact JWT: three base64url segments, header always starts with "eyJ". */
  const JWT_SHAPE = /^ey[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/;

  /**
   * Shannon entropy in bits per symbol: H = -sum(p(x) * log2(p(x))).
   * @param {string} input
   * @returns {number}
   */
  function shannonEntropy(input) {
    const str = String(input == null ? '' : input);
    if (str.length === 0) return 0;
    const freq = new Map();
    for (const ch of str) freq.set(ch, (freq.get(ch) || 0) + 1);
    let h = 0;
    for (const count of freq.values()) {
      const p = count / str.length;
      h -= p * Math.log2(p);
    }
    return h;
  }

  /**
   * True when the value looks like a serialised bearer token rather than
   * random noise. Deleting a JWT logs the user out, so it must stay locked.
   * @param {string} value
   * @returns {boolean}
   */
  function looksLikeJwt(value) {
    const str = String(value == null ? '' : value);
    return str.length >= 40 && str.length <= 8192 && JWT_SHAPE.test(str);
  }

  /**
   * Structural shield: a JSON object carrying application keys is user state.
   * @param {string} value
   * @returns {boolean}
   */
  function structuralAsset(value) {
    const str = String(value == null ? '' : value);
    if (str.length === 0 || str.length > CONFIG.jsonParseCap) return false;
    if (str.charCodeAt(0) !== 123 /* { */ && str.charCodeAt(0) !== 91 /* [ */) return false;
    let parsed;
    try {
      parsed = JSON.parse(str);
    } catch (err) {
      return false;
    }
    if (!parsed || typeof parsed !== 'object') return false;
    const keys = Array.isArray(parsed) ? parsed.flatMap((entry) => (entry && typeof entry === 'object' ? Object.keys(entry) : [])) : Object.keys(parsed);
    return keys.some((key) => {
      const lower = String(key).toLowerCase();
      return STRUCTURAL_KEYS.some((needle) => lower.includes(needle));
    });
  }

  /**
   * Classify a stale / oversized / marker-named entry.
   * @param {string} key
   * @param {string} value
   * @param {number} [now]
   * @returns {string|null} rule id, or null when the entry is not junk
   */
  function junkRule(key, value, now) {
    const lowerKey = String(key == null ? '' : key).toLowerCase();
    const str = String(value == null ? '' : value);
    if (str.length > CONFIG.oversizeThreshold) return 'oversized-payload';
    if (JUNK_KEY_MARKERS.some((marker) => lowerKey.includes(marker))) return 'junk-key-marker';

    // Unix seconds (10 digits) or milliseconds (13 digits).
    if (/^\d{10}$/.test(str) || /^\d{13}$/.test(str)) {
      const ms = str.length === 13 ? Number(str) : Number(str) * 1000;
      const reference = Number.isFinite(now) ? now : Date.now();
      if (Number.isFinite(ms) && ms > 0 && reference - ms > CONFIG.staleAgeMs) return 'stale-timestamp';
    }
    return null;
  }

  /**
   * Score one key/value pair.
   *
   * @param {string} key
   * @param {string} value
   * @param {{now?:number}} [options]
   * @returns {{category:'assets'|'privacy'|'junk'|'none', score:number, matchedRule:string, locked:boolean}}
   */
  function classify(key, value, options) {
    const opts = options || {};
    const lowerKey = String(key == null ? '' : key).toLowerCase();
    const str = value == null ? '' : String(value);
    const lowerValue = str.toLowerCase();
    const sample = str.length > CONFIG.maxScanLen ? str.slice(0, CONFIG.maxScanLen) : str;

    // ---- Track 1: behavioural assets (locked, never auto-cleaned) ----------
    if (ASSET_KEYWORDS.some((needle) => lowerKey.includes(needle))) {
      return { category: 'assets', score: 0, matchedRule: 'behavioural-key', locked: true };
    }
    if (looksLikeJwt(sample)) {
      return { category: 'assets', score: 0, matchedRule: 'jwt-credential', locked: true };
    }
    if (structuralAsset(sample)) {
      return { category: 'assets', score: 0, matchedRule: 'structural-state', locked: true };
    }

    // ---- Track 2: privacy threat -------------------------------------------
    let score = 0;
    const rules = [];
    for (const pattern of PRIVACY_KEY_PATTERNS) {
      if (lowerKey.includes(pattern)) {
        // A tracking key name is high-confidence evidence on its own: it is the
        // only single signal allowed to reach the automatic-clean threshold.
        score += 70;
        rules.push('key-pattern:' + pattern);
        break;
      }
    }
    // Entropy only counts when the value also looks like a machine token, so
    // long prose or minified markup never reaches the auto-clean threshold.
    // On its own it stays below that threshold on purpose: random-looking
    // values are also what legitimate CSRF and session tokens look like.
    if (
      sample.length >= CONFIG.entropyMinLen &&
      OPAQUE_TOKEN.test(sample) &&
      shannonEntropy(sample) > CONFIG.entropyThreshold
    ) {
      score += 45;
      rules.push('opaque-high-entropy');
    }
    if (SENSITIVE_VALUE_TERMS.some((term) => lowerValue.includes(term))) {
      score += 80;
      rules.push('sensitive-location');
    }
    if (score >= CONFIG.privacyFloor) {
      return {
        category: 'privacy',
        score: Math.min(score, 100),
        matchedRule: rules.join('+'),
        locked: false
      };
    }

    // ---- Track 3: junk -----------------------------------------------------
    const junk = junkRule(key, str, opts.now);
    if (junk) {
      return { category: 'junk', score: CONFIG.junkScore, matchedRule: junk, locked: false };
    }

    return { category: 'none', score: 0, matchedRule: '', locked: false };
  }

  /**
   * Freeze an item into the shape used by the UI and the service worker.
   * @param {object} item
   * @param {string[]} [keptKeys] Per-host permanent whitelist.
   * @returns {object}
   */
  function applyWhitelist(item, keptKeys) {
    const kept = Array.isArray(keptKeys) ? keptKeys : [];
    if (kept.indexOf(item.key) !== -1) {
      return Object.assign({}, item, {
        category: 'assets',
        score: 0,
        matchedRule: 'whitelist',
        locked: true
      });
    }
    return item;
  }

  root.CA = root.CA || {};
  root.CA.classifier = {
    CONFIG,
    shannonEntropy,
    looksLikeJwt,
    structuralAsset,
    junkRule,
    classify,
    applyWhitelist
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
