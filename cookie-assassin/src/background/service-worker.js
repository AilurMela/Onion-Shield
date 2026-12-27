/**
 * Cookie-Assassin - Background service worker.
 *
 * Responsibilities
 *  1. Declarative rule set: block third-party trackers and strip their Referer.
 *  2. Identity injection: publish the current seed + trust tier into the page's
 *     MAIN world at commit time, before any page script can read a fingerprint.
 *  3. Post-load audit: classify cookies and web storage, paint a badge, and
 *     remove only the items the engine marked as auto-cleanable.
 *  4. Surgical rollback: if the page broke after a deletion, restore exactly the
 *     blamed keys in place (no reload) and whitelist them permanently.
 *
 * Least privilege
 *  - Cookies are read with chrome.cookies.getAll({url}) scoped to one site.
 *  - Target pages are scripted only in response to webNavigation events.
 *  - Nothing about the browsing history is stored: only per-host whitelists and
 *    two aggregate counters.
 *
 * References
 *  - service worker lifecycle: https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/Background_scripts
 *  - scripting.executeScript:  https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/scripting/executeScript
 *  - webNavigation:            https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/webNavigation
 *  - cookies:                  https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/cookies
 */
'use strict';

importScripts(
  '/src/core/trust.js',
  '/src/core/classifier.js',
  '/src/core/engine.js',
  '/src/core/identity.js',
  '/src/background/proxy-controller.js'
);

const AUTO_DELAY_MS = 2000;
const WATCHDOG_MS = 3000;
const MAX_ERROR_TEXTS = 40;
const MAX_ERROR_TEXT_LENGTH = 200;

/** Injected content scripts, always loaded together with their core module. */
const SCAN_FILES = ['/src/core/classifier.js', '/src/content/content-scan.js'];

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isHttpUrl(url) {
  return typeof url === 'string' && /^https?:/i.test(url);
}

/**
 * Publish the identity into the MAIN world. The property is non-enumerable and
 * read-only so page scripts cannot strip the protection by overwriting it.
 * @param {object} identity
 */
function publishIdentity(identity) {
  try {
    Object.defineProperty(window, '__caIdentity__', {
      value: identity,
      configurable: false,
      enumerable: false,
      writable: false
    });
  } catch (err) {
    /* already defined by a previous injection */
  }
}

/** MAIN-world watchdog installer: counts crash signals, never blocks the page. */
function installWatchdog() {
  if (window.__caWatchdogInstalled__) return;
  Object.defineProperty(window, '__caWatchdogInstalled__', {
    value: true,
    configurable: false,
    enumerable: false,
    writable: false
  });

  const state = {
    initialDom: document.getElementsByTagName('*').length,
    consoleErrors: 0,
    networkAuthErrors: 0,
    errorTexts: [],
    domDropRatio: 0
  };
  Object.defineProperty(window, '__caWatchdog__', {
    value: state,
    configurable: false,
    enumerable: false,
    writable: false
  });

  const pushError = (text) => {
    const value = String(text == null ? '' : text).slice(0, 200);
    if (!value) return;
    if (state.errorTexts.length >= 40) state.errorTexts.shift();
    state.errorTexts.push(value);
  };

  const originalConsoleError = console.error;
  console.error = function patchedConsoleError() {
    state.consoleErrors++;
    const text = Array.prototype.map.call(arguments, (value) => String(value)).join(' ');
    pushError(text);
    if (/(^|\D)(401|403)(\D|$)/.test(text)) state.networkAuthErrors++;
    return originalConsoleError.apply(console, arguments);
  };

  window.addEventListener('error', (event) => {
    pushError((event && (event.message || (event.error && event.error.message))) || '');
  });
  window.addEventListener('unhandledrejection', (event) => {
    const reason = event && event.reason;
    pushError((reason && reason.message) || String(reason || ''));
  });
}

/** Read watchdog counters and recompute the DOM drop ratio. */
function readWatchdog() {
  const state = window.__caWatchdog__;
  if (!state) return null;
  const current = document.getElementsByTagName('*').length;
  state.domDropRatio = state.initialDom > 0 ? Math.max(0, (state.initialDom - current) / state.initialDom) : 0;
  return {
    initialDom: state.initialDom,
    currentDom: current,
    consoleErrors: state.consoleErrors,
    networkAuthErrors: state.networkAuthErrors,
    errorTexts: state.errorTexts.slice(),
    domDropRatio: state.domDropRatio
  };
}

// ---------------------------------------------------------------------------
// Rule set
// ---------------------------------------------------------------------------
async function registerDnrRules() {
  const rules = self.CA.engine.buildDnrRules();
  try {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.map((rule) => rule.id).filter((id) => Number.isInteger(id));
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds, addRules: rules });
  } catch (err) {
    // A rejected rule set would otherwise void every rule; keep the old set.
    console.warn('[Cookie-Assassin] DNR rules rejected:', err && err.message);
  }
}

// ---------------------------------------------------------------------------
// Trust resolution
// ---------------------------------------------------------------------------
async function resolveTrust(hostname) {
  if (self.CA.trust.isHighTrustHost(hostname)) return { tier: 'high-trust', locked: true };

  let override = 'auto';
  try {
    const data = await chrome.storage.local.get('trustOverrides');
    const map = (data && data.trustOverrides) || {};
    override = map[hostname] || 'auto';
  } catch (err) {
    override = 'auto';
  }

  let cookies = [];
  try {
    cookies = await chrome.cookies.getAll({ url: 'https://' + hostname + '/' });
  } catch (err) {
    cookies = [];
  }
  return self.CA.trust.resolveTier({
    hostname,
    override,
    hasSession: self.CA.trust.hasSessionCookie(cookies)
  });
}

// ---------------------------------------------------------------------------
// Identity injection
// ---------------------------------------------------------------------------
chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (!details || details.frameId !== 0 || !isHttpUrl(details.url)) return;
  try {
    const identity = await self.ProxyController.ensureIdentity();
    const hostname = new URL(details.url).hostname;
    const trust = await resolveTrust(hostname);
    await chrome.scripting.executeScript({
      target: { tabId: details.tabId },
      world: 'MAIN',
      injectImmediately: true,
      func: publishIdentity,
      args: [
        {
          seed: identity.seed,
          profileIndex: identity.profileIndex,
          profile: identity.profile,
          tier: trust.tier,
          locked: trust.locked
        }
      ]
    });
  } catch (err) {
    /* restricted page, closed tab, or blocked injection */
  }
});

// ---------------------------------------------------------------------------
// Post-load audit
// ---------------------------------------------------------------------------
chrome.webNavigation.onCompleted.addListener((details) => {
  if (!details || details.frameId !== 0 || !isHttpUrl(details.url)) return;
  const tabId = details.tabId;
  const url = details.url;
  setTimeout(() => {
    autoProtect(tabId, url).catch(() => {});
  }, AUTO_DELAY_MS);
});

async function autoProtect(tabId, url) {
  const hostname = new URL(url).hostname;
  const kept = await getKeptKeys(hostname);
  const items = await scanSite(tabId, url, kept);

  const badge = self.CA.engine.badgeFor(items);
  await chrome.action.setBadgeText({ tabId, text: badge.text });
  if (badge.text) await chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });

  const trust = await resolveTrust(hostname);
  const threats = self.CA.engine.pickAutoThreats(items, self.CA.classifier.CONFIG.autoCleanThreshold);
  if (!self.CA.engine.shouldAutoClean(trust, threats)) return;

  await silentClean(tabId, hostname, threats);
}

/**
 * Classify this site's cookies and web storage.
 * @returns {Promise<Array<object>>}
 */
async function scanSite(tabId, url, keptKeys) {
  const cookies = await chrome.cookies.getAll({ url });
  const classify = self.CA.classifier.classify;

  const cookieItems = [];
  for (const cookie of cookies) {
    const verdict = classify(cookie.name, cookie.value);
    if (verdict.category === 'none') continue;
    const record = {
      id: 'cookie::' + cookie.name + '::' + (cookie.path || '/'),
      key: cookie.name,
      name: cookie.name,
      value: cookie.value,
      type: 'cookie',
      category: verdict.category,
      score: verdict.score,
      matchedRule: verdict.matchedRule,
      locked: verdict.locked,
      // Keep the raw record so a rollback can recreate the cookie exactly.
      cookie
    };
    cookieItems.push(self.CA.classifier.applyWhitelist(record, keptKeys));
  }

  await chrome.scripting.executeScript({ target: { tabId }, files: SCAN_FILES });
  const [storageResult] = await chrome.scripting.executeScript({
    target: { tabId },
    func: (keys) => self.__caScanStorage__(keys),
    args: [keptKeys]
  });

  const storage = (storageResult && storageResult.result) || { items: [] };
  return cookieItems.concat(storage.items || []);
}

async function getKeptKeys(hostname) {
  try {
    const data = await chrome.storage.local.get('permanentWhitelist');
    const map = (data && data.permanentWhitelist) || {};
    return Array.isArray(map[hostname]) ? map[hostname] : [];
  } catch (err) {
    return [];
  }
}

// ---------------------------------------------------------------------------
// Removal + rollback
// ---------------------------------------------------------------------------
async function silentClean(tabId, hostname, threats) {
  try {
    await chrome.scripting.executeScript({ target: { tabId }, world: 'MAIN', func: installWatchdog });
  } catch (err) {
    return; // cannot observe the page -> never delete blind
  }

  for (const item of threats) {
    try {
      if (item.type === 'cookie') {
        await chrome.cookies.remove({ url: cookieUrl(item.cookie), name: item.name });
      }
    } catch (err) {
      /* read-only or already gone */
    }
  }

  const storageThreats = threats.filter((item) => item.type !== 'cookie');
  if (storageThreats.length) {
    try {
      await chrome.scripting.executeScript({
        target: { tabId },
        func: removeStorageKeys,
        args: [storageThreats.map((item) => ({ key: item.key, type: item.type }))]
      });
    } catch (err) {
      /* restricted page */
    }
  }

  await sleep(WATCHDOG_MS);

  let stats = null;
  try {
    const [result] = await chrome.scripting.executeScript({ target: { tabId }, world: 'MAIN', func: readWatchdog });
    stats = (result && result.result) || null;
  } catch (err) {
    stats = null;
  }
  if (!stats) return;

  const crashed = stats.domDropRatio > 0.7;
  const noisy = stats.consoleErrors > 5 || stats.networkAuthErrors > 2;
  if (!crashed && !noisy) return;

  const blamed = self.CA.engine.matchRollbackCandidates(stats.errorTexts, threats);
  await restoreEntries(tabId, hostname, blamed);
}

/** MAIN world is not needed here: storage belongs to the isolated world. */
function removeStorageKeys(list) {
  for (const entry of list) {
    try {
      const store = entry.type === 'localStorage' ? window.localStorage : window.sessionStorage;
      store.removeItem(entry.key);
    } catch (err) {
      /* quota or access error */
    }
  }
}

/**
 * Recreate removed cookies with their original attributes, restart the identity
 * watchdog counters, and whitelist the blamed keys permanently.
 */
async function restoreEntries(tabId, hostname, entries) {
  if (!entries || entries.length === 0) return;

  const data = await chrome.storage.local.get('permanentWhitelist');
  const map = (data && data.permanentWhitelist) || {};
  const list = Array.isArray(map[hostname]) ? map[hostname] : [];
  for (const entry of entries) {
    if (list.indexOf(entry.key) === -1) list.push(entry.key);
  }
  map[hostname] = list;
  await chrome.storage.local.set({ permanentWhitelist: map });

  for (const entry of entries) {
    if (entry.type !== 'cookie') continue;
    const payload = self.CA.engine.buildCookieRestorePayload(entry.cookie);
    if (!payload) continue;
    try {
      await chrome.cookies.set(payload);
    } catch (err) {
      /* attribute not supported on this platform */
    }
  }

  const storageEntries = entries.filter((entry) => entry.type !== 'cookie');
  if (storageEntries.length) {
    try {
      await chrome.scripting.executeScript({
        target: { tabId },
        func: restoreStorageKeys,
        args: [storageEntries.map((entry) => ({ key: entry.key, type: entry.type, value: entry.value }))]
      });
    } catch (err) {
      /* restricted page */
    }
  }
}

function restoreStorageKeys(list) {
  for (const entry of list) {
    try {
      const store = entry.type === 'localStorage' ? window.localStorage : window.sessionStorage;
      store.setItem(entry.key, entry.value == null ? '' : String(entry.value));
    } catch (err) {
      /* quota or access error */
    }
  }
}

/**
 * Cookie URL used for removal. Same construction rule as in the engine, so the
 * remove call addresses exactly the cookie we classified.
 */
function cookieUrl(cookie) {
  if (!cookie) return '';
  const host = String(cookie.domain || '').replace(/^\./, '');
  const path = typeof cookie.path === 'string' && cookie.path.charAt(0) === '/' ? cookie.path : '/';
  return (cookie.secure ? 'https' : 'http') + '://' + host + path;
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------
chrome.runtime.onInstalled.addListener(() => {
  registerDnrRules();
  self.ProxyController.applyProxySettings();
});

chrome.runtime.onStartup.addListener(() => {
  registerDnrRules();
  self.ProxyController.applyProxySettings();
});
