/**
 * Cookie-Assassin - Decision engine (shared core, dependency-free).
 *
 * Every "what should happen" decision lives here as a pure function so it can
 * be unit-tested without a browser. The service worker and the popup only
 * execute these decisions against chrome.* APIs.
 *
 * References
 *  - declarativeNetRequest API: https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/declarativeNetRequest
 *  - cookies API:                https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/cookies
 *  - scripting API:              https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/scripting
 */
(function (root) {
  'use strict';

  /** Tracker / analytics hosts blocked in a third-party context. */
  const TRACKER_DOMAINS = Object.freeze([
    'google-analytics.com',
    'googletagmanager.com',
    'doubleclick.net',
    'facebook.net',
    'hotjar.com',
    'mixpanel.com',
    'segment.io',
    'amplitude.com',
    'scorecardresearch.com',
    'criteo.com',
    'taboola.com',
    'outbrain.com'
  ]);

  /** Request types worth touching. Kept static so a typo cannot void rules. */
  const BLOCK_RESOURCE_TYPES = Object.freeze([
    'script',
    'sub_frame',
    'image',
    'xmlhttprequest',
    'ping',
    'media',
    'font',
    'other'
  ]);

  const HEADER_RESOURCE_TYPES = Object.freeze(['script', 'xmlhttprequest', 'image', 'sub_frame', 'ping']);

  const PROXY_MODES = Object.freeze(['direct', 'fixed_servers']);
  const PROXY_SCHEMES = Object.freeze(['http', 'https', 'socks4', 'socks5']);

  /**
   * Build the dynamic declarativeNetRequest rule set.
   *
   * Both rule families are scoped with domainType:'thirdParty' so a first-party
   * navigation to the tracker's own site keeps working; the previous version
   * omitted this and blocked google-analytics.com even when the user opened it
   * deliberately.
   *
   * @param {string[]} [domains]
   * @returns {Array<object>} rules ready for updateDynamicRules({addRules})
   */
  function buildDnrRules(domains) {
    const list = Array.isArray(domains) && domains.length ? domains : TRACKER_DOMAINS;
    const rules = [];
    list.forEach((domain, index) => {
      rules.push({
        id: index + 1,
        priority: 1,
        action: { type: 'block' },
        condition: {
          requestDomains: [domain],
          domainType: 'thirdParty',
          resourceTypes: BLOCK_RESOURCE_TYPES.slice()
        }
      });
      rules.push({
        id: 1000 + index + 1,
        priority: 2,
        action: {
          type: 'modifyHeaders',
          requestHeaders: [{ header: 'Referer', operation: 'remove' }]
        },
        condition: {
          requestDomains: [domain],
          domainType: 'thirdParty',
          resourceTypes: HEADER_RESOURCE_TYPES.slice()
        }
      });
    });
    return rules;
  }

  /**
   * Items the background worker may delete without asking.
   * @param {Array<object>} items
   * @param {number} threshold
   * @returns {Array<object>}
   */
  function pickAutoThreats(items, threshold) {
    const list = Array.isArray(items) ? items : [];
    const floor = Number.isFinite(threshold) ? threshold : 70;
    return list.filter(
      (item) =>
        item &&
        item.category === 'privacy' &&
        item.locked !== true &&
        Number(item.score) >= floor
    );
  }

  /**
   * Automatic deletion is only allowed on pages that are neither high-trust nor
   * frozen (i.e. no active session). This closes a real regression risk: a
   * logged-in checkout would otherwise lose its own session cookies silently.
   *
   * @param {{tier?:string, locked?:boolean}|null} trust
   * @param {Array<object>} threats
   * @returns {boolean}
   */
  function shouldAutoClean(trust, threats) {
    if (!trust || trust.locked === true) return false;
    if (trust.tier === 'high-trust' || trust.tier === 'frozen') return false;
    return Array.isArray(threats) && threats.length > 0;
  }

  /**
   * Badge text/colour for the current tab.
   * @param {Array<object>} items
   * @returns {{text:string, color:string}}
   */
  function badgeFor(items) {
    const list = Array.isArray(items) ? items : [];
    const privacy = list.filter((item) => item && item.category === 'privacy');
    if (privacy.length) return { text: String(privacy.length), color: '#FF0080' };
    const junk = list.filter((item) => item && item.category === 'junk');
    if (junk.length) return { text: String(junk.length), color: '#F59E0B' };
    return { text: '', color: '#FF0080' };
  }

  /**
   * Build the chrome.cookies.set payload that recreates a cookie EXACTLY.
   * The previous restore path only carried name+value, which downgraded
   * HttpOnly/SameSite/domain cookies and could log the user out for good.
   *
   * @param {object} cookie A chrome.cookies.Cookie-like record.
   * @returns {object|null}
   */
  function buildCookieRestorePayload(cookie) {
    if (!cookie || typeof cookie.name !== 'string' || !cookie.name) return null;
    const host = String(cookie.domain || '')
      .replace(/^\./, '')
      .toLowerCase();
    if (!host) return null;

    const path = typeof cookie.path === 'string' && cookie.path.charAt(0) === '/' ? cookie.path : '/';
    const scheme = cookie.secure ? 'https' : 'http';
    const payload = {
      url: scheme + '://' + host + path,
      name: cookie.name,
      value: cookie.value == null ? '' : String(cookie.value)
    };
    // Preserve domain-cookie scope; a host-only cookie must stay host-only.
    if (cookie.hostOnly === false) payload.domain = host;
    payload.path = path;
    if (cookie.secure) payload.secure = true;
    if (cookie.httpOnly) payload.httpOnly = true;
    if (cookie.sameSite && cookie.sameSite !== 'unspecified') payload.sameSite = cookie.sameSite;
    if (Number.isFinite(cookie.expirationDate)) payload.expirationDate = cookie.expirationDate;
    if (typeof cookie.storeId === 'string' && cookie.storeId) payload.storeId = cookie.storeId;
    return payload;
  }

  /**
   * Choose which deleted entries a crash report actually blames.
   *
   * Matching is literal substring search, so keys shorter than 4 characters are
   * ignored: a key named "a" or "id" would otherwise match every error message
   * and whitelist nearly everything.
   *
   * @param {string[]} errorTexts
   * @param {Array<{key:string}>} entries
   * @returns {Array<object>}
   */
  function matchRollbackCandidates(errorTexts, entries) {
    const text = (Array.isArray(errorTexts) ? errorTexts : []).join(' ');
    if (!text) return [];
    const list = Array.isArray(entries) ? entries : [];
    return list.filter((entry) => {
      if (!entry || typeof entry.key !== 'string') return false;
      const key = entry.key;
      if (key.length < 4) return false;
      return text.indexOf(key) !== -1;
    });
  }

  /**
   * Split a user selection into cookie work and storage work.
   * @param {Array<object>} items
   * @param {string[]} selectedIds Item ids chosen in the popup.
   * @returns {{cookies:Array<object>, storage:Array<object>}}
   */
  function buildCleanPlan(items, selectedIds) {
    const chosen = new Set(Array.isArray(selectedIds) ? selectedIds : []);
    const cookies = [];
    const storage = [];
    for (const item of Array.isArray(items) ? items : []) {
      if (!item || !chosen.has(item.id)) continue;
      if (item.type === 'cookie') cookies.push(item);
      else storage.push(item);
    }
    return { cookies, storage };
  }

  /**
   * Validate a user-supplied proxy configuration before it reaches chrome.proxy.
   * Garbage in this object used to be pushed straight into the browser profile.
   *
   * @param {object} config
   * @returns {{ok:boolean, error?:string, value?:object}}
   */
  function validateProxyConfig(config) {
    const cfg = config || {};
    const mode = String(cfg.mode || '');
    if (PROXY_MODES.indexOf(mode) === -1) return { ok: false, error: 'unsupported-mode' };
    if (mode === 'direct') return { ok: true, value: { mode: 'direct' } };

    const scheme = String(cfg.scheme || 'http').toLowerCase();
    if (PROXY_SCHEMES.indexOf(scheme) === -1) return { ok: false, error: 'unsupported-scheme' };

    const host = String(cfg.host || '').trim();
    if (!host || host.length > 255) return { ok: false, error: 'invalid-host' };
    const hostShape = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/i;
    if (!hostShape.test(host) && !/^\[[0-9a-f:]+\]$/i.test(host)) {
      return { ok: false, error: 'invalid-host' };
    }

    const port = Number(cfg.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return { ok: false, error: 'invalid-port' };

    return {
      ok: true,
      value: {
        mode: 'fixed_servers',
        rules: { singleProxy: { scheme, host, port } }
      }
    };
  }

  root.CA = root.CA || {};
  root.CA.engine = {
    TRACKER_DOMAINS,
    buildDnrRules,
    pickAutoThreats,
    shouldAutoClean,
    badgeFor,
    buildCookieRestorePayload,
    matchRollbackCandidates,
    buildCleanPlan,
    validateProxyConfig
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
