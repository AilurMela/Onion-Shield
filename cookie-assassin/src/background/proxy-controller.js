/**
 * Cookie-Assassin - Proxy controller and identity store.
 *
 * Loaded into the service worker with importScripts(). It is the only place
 * that writes to chrome.proxy and the only place that creates identity seeds.
 *
 * Privacy notes (changed in 6.1.0)
 *  - No network request is made unless the user explicitly enables
 *    "rotateOnNetworkChange". The previous build called api.ipify.org on every
 *    navigation burst, which meant the privacy extension told a third party the
 *    user's IP address and browsing rhythm.
 *  - chrome.proxy is mutated only after an explicit opt-in, and is reverted
 *    when the user turns the feature off.
 *
 * References
 *  - chrome.proxy:   https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/proxy
 *  - storage.session: https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/storage/session
 */
'use strict';

(function (root) {
  const IDENTITY_KEY = 'identity';
  const STATE_KEY = 'identityState';
  const PROXY_APPLIED_KEY = 'proxyApplied';
  const IP_ECHO_URL = 'https://api.ipify.org?format=json';

  function randomBytes() {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    return bytes;
  }

  async function readSession(key) {
    try {
      const data = await chrome.storage.session.get(key);
      return data ? data[key] : undefined;
    } catch (err) {
      return undefined;
    }
  }

  async function writeSession(key, value) {
    try {
      await chrome.storage.session.set({ [key]: value });
    } catch (err) {
      /* storage may be unavailable in rare browser modes - stay silent */
    }
  }

  /** @returns {Promise<object|null>} */
  async function getIdentity() {
    const identity = await readSession(IDENTITY_KEY);
    if (!identity || !root.CA.identity.isValidSeed(identity.seed)) return null;
    return identity;
  }

  /** @returns {Promise<object>} */
  async function rotateIdentity() {
    const identity = root.CA.identity.createIdentity(randomBytes, Date.now());
    await writeSession(IDENTITY_KEY, identity);
    return identity;
  }

  /**
   * Best-effort public IP hash. Called only when the user opted in.
   * @returns {Promise<string|null>}
   */
  async function currentIpHash() {
    try {
      const response = await fetch(IP_ECHO_URL, { cache: 'no-store', credentials: 'omit' });
      if (!response.ok) return null;
      const data = await response.json();
      const ip = data && data.ip ? String(data.ip) : '';
      return ip ? String(root.CA.identity.hashString(ip)) : null;
    } catch (err) {
      return null;
    }
  }

  /**
   * Resolve the identity for this navigation, rotating when the network moved.
   * @returns {Promise<object>}
   */
  async function ensureIdentity() {
    let identity = await getIdentity();
    if (!identity) identity = await rotateIdentity();

    const settings = await chrome.storage.local.get('rotation');
    const enabled = !!(settings && settings.rotation && settings.rotation.rotateOnNetworkChange);
    if (!enabled) return identity;

    const now = Date.now();
    const lastCheck = Number(await readSession(STATE_KEY));
    const ipHash = await currentIpHash();
    const plan = root.CA.identity.planIpRotation(identity, ipHash, now, lastCheck);
    if (plan.checked) await writeSession(STATE_KEY, now);
    if (plan.rotate) return rotateIdentity();

    if (plan.ipHash && identity.ipHash !== plan.ipHash) {
      identity = Object.assign({}, identity, { ipHash: plan.ipHash });
      await writeSession(IDENTITY_KEY, identity);
    }
    return identity;
  }

  /**
   * Apply (or revert) the optional proxy configuration.
   * @returns {Promise<{applied:boolean, error?:string}>}
   */
  async function applyProxySettings() {
    const data = await chrome.storage.local.get(['proxyConfig', PROXY_APPLIED_KEY]);
    const config = data ? data.proxyConfig : null;
    const wasApplied = !!(data && data[PROXY_APPLIED_KEY]);

    if (!config || config.enabled !== true) {
      if (wasApplied) {
        try {
          await chrome.proxy.settings.clear({ scope: 'regular' });
        } catch (err) {
          /* nothing to clear */
        }
        await chrome.storage.local.set({ [PROXY_APPLIED_KEY]: false });
      }
      return { applied: false };
    }

    const checked = root.CA.engine.validateProxyConfig(config);
    if (!checked.ok) return { applied: false, error: checked.error };

    try {
      await chrome.proxy.settings.set({ value: checked.value, scope: 'regular' });
      await chrome.storage.local.set({ [PROXY_APPLIED_KEY]: true });
      return { applied: true };
    } catch (err) {
      // Invalid config or proxy unavailable: leave browser settings untouched.
      return { applied: false, error: 'proxy-unavailable' };
    }
  }

  root.ProxyController = {
    getIdentity,
    rotateIdentity,
    ensureIdentity,
    applyProxySettings
  };
})(typeof globalThis !== 'undefined' ? globalThis : this);
