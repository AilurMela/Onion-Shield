/**
 * Cookie-Assassin - Web storage scanner (ISOLATED world, injected on demand).
 *
 * Only web storage is touched here. Cookies are read exclusively through
 * chrome.cookies in the service worker and popup, so page storage and cookies
 * never share a code path that could cross-contaminate a wrong origin.
 *
 * References
 *  - Storage API: https://developer.mozilla.org/docs/Web/API/Storage
 *  - requestIdleCallback: https://developer.mozilla.org/docs/Web/API/Window/requestIdleCallback
 */
(function (root) {
  'use strict';

  /** Hard ceiling so a hostile page cannot queue an unbounded scan. */
  const MAX_KEYS_PER_STORE = 5000;

  function readStore(store) {
    const keys = [];
    try {
      for (let i = 0; i < store.length && keys.length < MAX_KEYS_PER_STORE; i++) {
        const key = store.key(i);
        if (typeof key === 'string') keys.push(key);
      }
    } catch (err) {
      // Storage blocked (third-party partition, sandbox, quota) -> treat empty.
    }
    return keys;
  }

  /**
   * Classify every key in localStorage and sessionStorage.
   * @param {string[]} keptKeys Per-host permanent whitelist.
   * @returns {{items:Array<object>, totals:object}}
   */
  function scan(keptKeys) {
    const classifier = root.CA && root.CA.classifier;
    if (!classifier) return { items: [], totals: { localStorage: 0, sessionStorage: 0 } };

    const kept = Array.isArray(keptKeys) ? keptKeys : [];
    const items = [];
    const totals = {};
    const stores = [
      { type: 'localStorage', prefix: 'ls::', store: root.localStorage },
      { type: 'sessionStorage', prefix: 'ss::', store: root.sessionStorage }
    ];

    for (const entry of stores) {
      if (!entry.store) {
        totals[entry.type] = 0;
        continue;
      }
      const keys = readStore(entry.store);
      totals[entry.type] = keys.length;

      for (const key of keys) {
        let value = '';
        try {
          value = entry.store.getItem(key) || '';
        } catch (err) {
          value = '';
        }
        const verdict = classifier.classify(key, value);
        if (verdict.category === 'none') continue;

        items.push(
          classifier.applyWhitelist(
            {
              id: entry.prefix + key,
              key,
              value,
              type: entry.type,
              category: verdict.category,
              score: verdict.score,
              matchedRule: verdict.matchedRule,
              locked: verdict.locked
            },
            kept
          )
        );
      }
    }
    return { items, totals };
  }

  /**
   * Defer the scan until the main thread is idle so the page keeps responding.
   * @param {string[]} keptKeys
   * @returns {Promise<{items:Array<object>, totals:object}>}
   */
  function scanStorage(keptKeys) {
    return new Promise((resolve) => {
      const run = () => resolve(scan(keptKeys));
      if (typeof requestIdleCallback === 'function') requestIdleCallback(run, { timeout: 3000 });
      else setTimeout(run, 0);
    });
  }

  root.CA = root.CA || {};
  root.CA.storage = { scan, scanStorage, MAX_KEYS_PER_STORE };
  root.__caScanStorage__ = scanStorage;
})(typeof globalThis !== 'undefined' ? globalThis : this);
