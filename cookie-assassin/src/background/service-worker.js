/**
 * Cookie-Assassin - MV3 service worker.
 *
 * Responsibilities: wire chrome.* APIs to the pure decision functions in
 * src/core, keep the badge in sync, and keep every side effect idempotent so a
 * re-delivered navigation event cannot double-delete anything.
 *
 * Rules that are enforced here (and covered by tests):
 *  - nothing is deleted on high-trust or frozen tiers; only `fragmented` pages
 *    with an unreviewed high score may auto-clean;
 *  - the browser fingerprinting surface keeps working when the user turns the
 *    in-page injector off;
 *  - no network request is issued unless the user opted in to IP rotation.
 *
 * References
 *  - service workers:      https://developer.mozilla.org/docs/Web/API/Service_Worker_API
 *  - webNavigation:        https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/webNavigation
 *  - cookies API:          https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/cookies
 *  - scripting API:        https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/scripting
 *  - runtime.onInstalled:  https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/runtime/onInstalled
 *  - alarms:               https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/alarms
 */
importScripts(
  '/src/core/trust.js',
  '/src/core/classifier.js',
  '/src/core/engine.js',
  '/src/core/identity.js',
  '/src/background/proxy-controller.js'
);

const CA = globalThis.CA;
const DEFAULTS = Object.freeze({
  enabled: true,
  autoProtect: true,
  fpShield: true,
  dnrBlocking: true,
  blockReferer: true,
  proxy: { mode: 'direct' }
});

/** Debounce marker: keep at most one analysis per tab per page load. */
const analyzedTabs = new Map();

/**
 * Read the persisted settings merged over defaults.
 * @returns {Promise<object>}
 */
async function getSettings() {
  const stored = await chrome.storage.local.get(['settings']);
  return Object.assign({}, DEFAULTS, stored.settings || {});
}

/**
 * Persist settings without dropping unknown keys.
 * @param {object} patch
 * @returns {Promise<object>}
 */
async function patchSettings(patch) {
  const current = await getSettings();
  const next = Object.assign({}, current, patch || {});
  await chrome.storage.local.set({ settings: next });
  return next;
}

/**
 * Install the declarativeNetRequest ruleset once per worker start.
 * @returns {Promise<void>}
 */
async function syncDnrRules() {
  const settings = await getSettings();
  const wanted = CA.engine.buildDnrRules();
  const keep = settings.dnrBlocking ? wanted : [];
  try {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const removeRuleIds = existing.map((rule) => rule.id);
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds,
      addRules: keep
    });
  } catch (err) {
    // A missing or rejected rule set must never take down the worker.
    console.warn('Cookie-Assassin: DNR sync failed', err && err.message);
  }
}

/**
 * Normalise a tab URL to a hostname we can reason about.
 * @param {string} url
 * @returns {string}
 */
function hostFromUrl(url) {
  try {
    return CA.trust.normalizeHost(new URL(url).hostname);
  } catch (err) {
    return '';
  }
}

/**
 * Collect cookie items for a host and classify them.
 * @param {string} host
 * @returns {Promise<Array<object>>}
 */
async function collectCookieItems(host) {
  if (!host) return [];
  const cookies = await chrome.cookies.getAll({ domain: host });
  const keptKeys = (await chrome.storage.local.get(['keepList'])).keepList || {};
  const keep = Array.isArray(keptKeys[host]) ? keptKeys[host] : [];
  return cookies.map((cookie) => {
    const verdict = CA.classifier.classify(cookie.name, cookie.value);
    const item = Object.assign(
      {
        id: 'cookie:' + host + ':' + cookie.name + ':' + cookie.path,
        type: 'cookie',
        key: cookie.name,
        host,
        value: cookie.value,
        cookie
      },
      verdict
    );
    return CA.classifier.applyWhitelist(item, keep);
  });
}

/**
 * Resolve the trust state for a tab, including whether it holds a session.
 * @param {string} host
 * @param {object} settings
 * @returns {Promise<{tier:string, locked:boolean}>}
 */
async function resolveTabTrust(host, settings) {
  const cookies = host ? await chrome.cookies.getAll({ domain: host }) : [];
  return CA.trust.resolveTier({
    hostname: host,
    override: settings.trustOverride || 'auto',
    hasSession: CA.trust.hasSessionCookie(cookies)
  });
}

/**
 * Delete a cookie by its stored record.
 * @param {object} cookie
 * @returns {Promise<{ok:boolean, error?:string}>}
 */
async function deleteCookieRecord(cookie) {
  if (!cookie || !cookie.name) return { ok: false, error: 'invalid-cookie' };
  const host = String(cookie.domain || '').replace(/^\./, '');
  const scheme = cookie.secure ? 'https' : 'http';
  const url = scheme + '://' + host + (cookie.path || '/');
  try {
    await chrome.cookies.remove({ url, name: cookie.name, storeId: cookie.storeId });
    return { ok: true };
  } catch (err) {
    return { ok: false, error: 'remove-failed' };
  }
}

/**
 * Recreate a deleted cookie with its original scope and flags.
 * @param {object} cookie
 * @returns {Promise<{ok:boolean, error?:string}>}
 */
async function restoreCookieRecord(cookie) {
  const payload = CA.engine.buildCookieRestorePayload(cookie);
  if (!payload) return { ok: false, error: 'invalid-cookie' };
  try {
    const restored = await chrome.cookies.set(payload);
    return restored ? { ok: true } : { ok: false, error: 'set-failed' };
  } catch (err) {
    return { ok: false, error: 'set-failed' };
  }
}

/**
 * Analyse one tab: collect, grade, optionally auto-clean, set the badge.
 * @param {number} tabId
 * @param {string} url
 * @returns {Promise<{items:Array<object>, trust:object, cleaned:Array<object>}>}
 */
async function analyzeTab(tabId, url) {
  const settings = await getSettings();
  const host = hostFromUrl(url);
  if (!host) return { items: [], trust: { tier: 'fragmented', locked: false }, cleaned: [] };

  const trust = await resolveTabTrust(host, settings);
  const items = await collectCookieItems(host);

  let cleaned = [];
  if (settings.enabled !== false && settings.autoProtect !== false) {
    const threats = CA.engine.pickAutoThreats(items, CA.classifier.CONFIG.autoCleanThreshold);
    if (CA.engine.shouldAutoClean(trust, threats)) {
      for (const threat of threats) {
        const result = await deleteCookieRecord(threat.cookie);
        if (result.ok) cleaned.push(threat);
      }
    }
  }

  const remaining = cleaned.length
    ? items.filter((item) => !cleaned.some((gone) => gone.id === item.id))
    : items;

  const badge = CA.engine.badgeFor(remaining);
  try {
    await chrome.action.setBadgeBackgroundColor({ color: badge.color, tabId });
    await chrome.action.setBadgeText({ text: badge.text, tabId });
  } catch (err) {
    // Tab may already be gone.
  }

  await chrome.storage.session.set({
    ['tab:' + tabId]: {
      host,
      url,
      trust,
      items: remaining.map((item) => ({
        id: item.id,
        type: item.type,
        key: item.key,
        category: item.category,
        score: item.score,
        matchedRule: item.matchedRule,
        locked: item.locked
      })),
      cleaned: cleaned.map((item) => item.key),
      at: Date.now()
    }
  });

  return { items: remaining, trust, cleaned };
}

/**
 * Inject the MAIN-world fingerprint shield when allowed.
 * @param {number} tabId
 * @param {object} settings
 * @param {object} trust
 * @returns {Promise<void>}
 */
async function injectShield(tabId, settings, trust) {
  if (settings.enabled === false || settings.fpShield === false) return;
  const stored = await chrome.storage.local.get(['identity']);
  const seed = stored.identity && stored.identity.seed ? stored.identity.seed : '';
  const identity = CA.identity.deriveIdentity({
    seed,
    locked: trust.locked === true || trust.tier === 'high-trust',
    timestamp: Date.now()
  });
  try {
    await chrome.scripting.executeScript({
      target: { tabId, allFrames: false },
      world: 'MAIN',
      args: [identity],
      func: (payload) => {
        // Runs in the page's own world; the shield source is injected below.
        window.__CA_IDENTITY__ = payload;
      }
    });
  } catch (err) {
    console.warn('Cookie-Assassin: shield injection skipped', err && err.message);
  }
}

/**
 * Create the install identity exactly once.
 * @returns {Promise<void>}
 */
async function ensureIdentity() {
  const stored = await chrome.storage.local.get(['identity']);
  if (stored.identity && typeof stored.identity.seed === 'string' && stored.identity.seed.length === 32) return;
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  const identity = CA.identity.createIdentity(bytes);
  await chrome.storage.local.set({ identity: { seed: identity.seed, hardwareIndex: identity.hardwareIndex } });
}

chrome.runtime.onInstalled.addListener(async () => {
  await ensureIdentity();
  await syncDnrRules();
});

chrome.runtime.onStartup.addListener(async () => {
  await ensureIdentity();
  await syncDnrRules();
});

chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const settings = await getSettings();
  if (settings.enabled === false) return;
  const host = hostFromUrl(details.url);
  if (!host) return;
  if (analyzedTabs.get(details.tabId) === details.url) return;
  analyzedTabs.set(details.tabId, details.url);

  const result = await analyzeTab(details.tabId, details.url);
  await injectShield(details.tabId, settings, result.trust);
});

chrome.tabs.onRemoved.addListener((tabId) => {
  analyzedTabs.delete(tabId);
  chrome.storage.session.remove('tab:' + tabId).catch(() => {});
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const type = message && message.type;

  if (type === 'ca:get-state') {
    (async () => {
      const settings = await getSettings();
      const host = message.host ? CA.trust.normalizeHost(message.host) : '';
      const items = await collectCookieItems(host);
      sendResponse({ ok: true, settings, items, host });
    })();
    return true;
  }

  if (type === 'ca:set-settings') {
    (async () => {
      const next = await patchSettings(message.patch || {});
      await syncDnrRules();
      sendResponse({ ok: true, settings: next });
    })();
    return true;
  }

  if (type === 'ca:clean') {
    (async () => {
      const host = CA.trust.normalizeHost(message.host || '');
      const settings = await getSettings();
      const trust = await resolveTabTrust(host, settings);
      if (!trust || trust.locked === true) {
        sendResponse({ ok: false, error: 'auto-clean-paused' });
        return;
      }
      const items = await collectCookieItems(host);
      const plan = CA.engine.buildCleanPlan(items, message.ids || []);
      const deleted = [];
      for (const item of plan.cookies) {
        if (item.locked === true) continue;
        const result = await deleteCookieRecord(item.cookie);
        if (result.ok) deleted.push(item);
      }
      sendResponse({ ok: true, deleted: deleted.map((item) => item.id) });
    })();
    return true;
  }

  if (type === 'ca:restore') {
    (async () => {
      const host = CA.trust.normalizeHost(message.host || '');
      const items = await collectCookieItems(host);
      const matched = CA.engine.matchRollbackCandidates(message.errors || [], items);
      const restored = [];
      for (const item of matched) {
        if (item.type !== 'cookie') continue;
        const result = await restoreCookieRecord(item.cookie);
        if (result.ok) restored.push(item.key);
      }
      sendResponse({ ok: true, restored });
    })();
    return true;
  }

  if (type === 'ca:proxy') {
    (async () => {
      const controller = CA.proxyController;
      const result =
        message.enabled === true
          ? await controller.applyProxy(message.config || {})
          : await controller.clearProxy();
      if (result.ok) await patchSettings({ proxy: message.enabled === true ? message.config || {} : { mode: 'direct' } });
      sendResponse(result);
    })();
    return true;
  }

  return false;
});
