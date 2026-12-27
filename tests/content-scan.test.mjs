import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { EXTENSION_ROOT, plain } from './helpers/load-core.mjs';

const FILES = ['src/core/classifier.js', 'src/content/content-scan.js'];

/** Minimal Storage implementation (Map-backed, ordered). */
function createStorage(entries = {}) {
  const map = new Map(Object.entries(entries));
  return {
    get length() {
      return map.size;
    },
    key(index) {
      return Array.from(map.keys())[index] || null;
    },
    getItem(key) {
      return map.has(key) ? map.get(key) : null;
    },
    setItem(key, value) {
      map.set(key, String(value));
    },
    removeItem(key) {
      map.delete(key);
    }
  };
}

/**
 * @param {{local?:object, session?:object, idle?:boolean}} options
 */
function bootScanner(options = {}) {
  const sandbox = {
    console,
    localStorage: createStorage(options.local),
    sessionStorage: createStorage(options.session),
    setTimeout: (fn) => {
      fn();
      return 1;
    }
  };
  if (options.idle) sandbox.requestIdleCallback = (fn) => fn();
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  for (const relative of FILES) {
    const absolute = path.join(EXTENSION_ROOT, relative);
    vm.runInContext(readFileSync(absolute, 'utf8'), sandbox, { filename: absolute });
  }
  return sandbox;
}

test('the scanner publishes its API on both names', () => {
  const sandbox = bootScanner();
  assert.equal(typeof sandbox.CA.storage.scan, 'function');
  assert.equal(typeof sandbox.__caScanStorage__, 'function');
});

test('it classifies both storage areas and reports totals', () => {
  const sandbox = bootScanner({
    local: {
      _ga: 'GA1.2.123456789.1234567890',
      'draft-order': '{"url":"/cart","title":"Cart"}',
      'cache_old': 'dark',
      benign: 'hello'
    },
    session: { ga_session: 'GA1.2.9' }
  });

  const result = sandbox.CA.storage.scan([]);
  const byKey = Object.fromEntries(result.items.map((item) => [item.key, item]));

  assert.deepEqual(plain(result.totals), { localStorage: 4, sessionStorage: 1 });
  assert.equal(result.items.length, 4, 'benign keys must not be reported');
  assert.equal(byKey._ga.category, 'privacy');
  assert.equal(byKey['draft-order'].category, 'assets', 'JSON application state is locked');
  assert.equal(byKey['cache_old'].category, 'junk');
  assert.equal(byKey.ga_session.id.startsWith('ss::'), true);
  assert.equal(byKey._ga.id, 'ls::_ga');
});

test('the permanent whitelist turns a threat into a locked asset', () => {
  const sandbox = bootScanner({ local: { _ga: 'GA1.2.1' } });
  const result = sandbox.CA.storage.scan(['_ga']);
  assert.equal(result.items.length, 1);
  assert.equal(result.items[0].category, 'assets');
  assert.equal(result.items[0].locked, true);
  assert.equal(result.items[0].matchedRule, 'whitelist');
  assert.equal(result.items[0].score, 0);
});

test('an oversized payload is junk and a huge value is never parsed', () => {
  const sandbox = bootScanner({ local: { blob: 'x'.repeat(6000) } });
  const result = sandbox.CA.storage.scan([]);
  assert.equal(result.items.length, 1);
  assert.equal(result.items[0].category, 'junk');
  assert.equal(result.items[0].matchedRule, 'oversized-payload');
});

test('scanStorage resolves through the idle callback when available', async () => {
  const sandbox = bootScanner({ local: { _ga: 'GA1.2.1' }, idle: true });
  const result = await sandbox.__caScanStorage__([]);
  assert.equal(result.items.length, 1);
  assert.equal(result.items[0].key, '_ga');
});

test('scanStorage falls back to a timer when requestIdleCallback is missing', async () => {
  const sandbox = bootScanner({ local: { gclid: 'abc' } });
  const result = await sandbox.__caScanStorage__([]);
  assert.equal(result.items.length, 1);
});

test('a blocked storage area degrades to zero instead of throwing', () => {
  const sandbox = bootScanner();
  sandbox.localStorage = {
    get length() {
      throw new Error('SecurityError');
    },
    key() {
      throw new Error('SecurityError');
    },
    getItem() {
      throw new Error('SecurityError');
    }
  };
  const result = sandbox.CA.storage.scan([]);
  assert.deepEqual(plain(result.items), []);
  assert.equal(result.totals.localStorage, 0);
});

test('the number of scanned keys is capped per store', () => {
  const sandbox = bootScanner();
  assert.equal(sandbox.CA.storage.MAX_KEYS_PER_STORE, 5000);
  const entries = {};
  for (let i = 0; i < 5100; i++) entries['k' + i] = 'v';
  const storage = createStorage(entries);
  // Replace with a store whose length is larger than the cap.
  Object.defineProperty(storage, 'length', { get: () => 5100 });
  sandbox.localStorage = storage;
  const result = sandbox.CA.storage.scan([]);
  assert.equal(result.totals.localStorage, 5000);
});
