/**
 * Cookie-Assassin - Trust tier resolution (shared core, dependency-free).
 *
 * This module is the SINGLE source of truth for "is this host trusted?". It is
 * loaded by the service worker (importScripts) and by the popup (<script>), so
 * both surfaces can never disagree about the active tier.
 *
 * Why suffix matching instead of substring matching:
 *   The previous implementation used hostname.indexOf('bank') !== -1, which
 *   also matched "evilbank-of-nowhere.example", "papaya.com" ('pay') and
 *   "notgov.cn". Any attacker able to register such a name would inherit the
 *   "high-trust" tier and therefore silently disable fingerprint protection.
 *   Trust is now decided on registrable-domain boundaries only.
 *
 * Reference: https://developer.mozilla.org/docs/Web/API/URL/hostname
 */
(function (root) {
  'use strict';

  /**
   * Domains whose registrable part is treated as high-trust: banking, payment
   * and government. Match rule: host === entry || host.endsWith('.' + entry).
   * Keep this list short, reviewed and public - it is a security boundary.
   */
  const TRUSTED_DOMAINS = [
    // Government (China / UK / US military)
    'gov.cn',
    'gov.uk',
    'mil',
    // Payment processors and card networks
    'alipay.com',
    'unionpay.com',
    '95516.com',
    'paypal.com',
    'stripe.com',
    // Retail checkouts commonly used for payments
    'taobao.com',
    'tmall.com',
    'jd.com',
    // Major retail banks
    'icbc.com.cn',
    'ccb.com',
    'abchina.com',
    'boc.cn',
    'bankofchina.com',
    'cmbchina.com',
    'psbc.com',
    'bankcomm.com'
  ];

  /**
   * Normalise a hostname: lowercase, strip port, strip trailing dot, strip a
   * leading "www." free of charge. Returns '' for unusable input.
   * @param {string} hostname
   * @returns {string}
   */
  function normalizeHost(hostname) {
    let host = String(hostname == null ? '' : hostname).trim().toLowerCase();
    if (!host) return '';
    // Cut anything that is not part of the host (path, query, credentials).
    host = host.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').split('/')[0];
    host = host.split('@').pop();
    host = host.replace(/:\d+$/, '');
    host = host.replace(/\.+$/, '');
    return host;
  }

  /**
   * True when the host belongs to (or is) a trusted domain, on a label
   * boundary. Sub-domains inherit trust; look-alike names do not.
   * @param {string} hostname
   * @returns {boolean}
   */
  function isHighTrustHost(hostname) {
    const host = normalizeHost(hostname);
    if (!host) return false;
    for (const domain of TRUSTED_DOMAINS) {
      if (host === domain) return true;
      if (host.endsWith('.' + domain)) return true;
    }
    return false;
  }

  /**
   * Pick the effective tier for a host.
   *
   * @param {object} input
   * @param {string} input.hostname      Current top-level hostname.
   * @param {string} [input.override]    User override: 'auto'|'trust'|'force'.
   * @param {boolean} [input.hasSession] Whether an auth-ish cookie was found.
   * @returns {{tier:'high-trust'|'frozen'|'fragmented', locked:boolean}}
   */
  function resolveTier(input) {
    const opts = input || {};
    if (isHighTrustHost(opts.hostname)) return { tier: 'high-trust', locked: true };

    const override = String(opts.override || 'auto').toLowerCase();
    if (override === 'trust') return { tier: 'frozen', locked: true };
    if (override === 'force') return { tier: 'fragmented', locked: false };

    const locked = opts.hasSession === true;
    return { tier: locked ? 'frozen' : 'fragmented', locked };
  }

  /**
   * Cookie names that indicate an authenticated session. Deliberately broad on
   * the read side and cheap: this only decides whether we may spoof, never
   * whether we delete something.
   * @param {Array<{name:string}>} cookies
   * @returns {boolean}
   */
  function hasSessionCookie(cookies) {
    if (!Array.isArray(cookies)) return false;
    const markers = ['token', 'session', 'auth', 'login', 'sid', 'ticket', 'jwt'];
    return cookies.some((cookie) => {
      const name = String((cookie && cookie.name) || '').toLowerCase();
      return markers.some((marker) => name.indexOf(marker) !== -1);
    });
  }

  root.CA = root.CA || {};
  root.CA.trust = {
    TRUSTED_DOMAINS,
    normalizeHost,
    isHighTrustHost,
    resolveTier,
    hasSessionCookie
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
