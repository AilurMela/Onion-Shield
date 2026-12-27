/**
 * Minimal `chrome.*` harness so the real service-worker source can be executed
 * in Node and inspected. Only the surface the worker touches is implemented.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { EXTENSION_ROOT } from './load-core.mjs';

/**
 * @returns {object} A fresh harness: { sandbox, calls, listeners, scheduled, run }
 */
export function createHarness() {
  const calls = [];
  const listeners = {};
  const scheduled = [];
  const fetchCalls = [];
  const storage = {
    local: {},
    session: {}
  };

  const storeApi = (area) => ({
    get: async (keys) => {
      const result = {};
      const list = typeof keys === 'string' ? [keys] : Array.isArray(keys) ? keys : Object.keys(keys || area);
      for (const key of list) if (key in area) result[key] = area[key];
      return result;
    },
    set: async (values) => {
      Object.assign(area, values);
    }
  });

  const chrome = {
    storage: { local: storeApi(storage.local), session: storeApi(storage.session) },
    cookies: {
      getAll: async () => [],
      get: async () => null,
      remove: async () => ({}),
      set: async () => ({})
    },
    declarativeNetRequest: {
      getDynamicRules: async () => [],
      updateDynamicRules: async (options) => {
        calls.push({ api: 'declarativeNetRequest.updateDynamicRules', options });
      }
    },
    scripting: {
      executeScript: async (options) => {
        calls.push({ api: 'scripting.executeScript', options });
        return [{ result: null }];
      }
    },
    webNavigation: {
      onCommitted: { addListener: (listener) => { listeners.committed = listener; } },
      onCompleted: { addListener: (listener) => { listeners.completed = listener; } }
    },
    runtime: {
      onInstalled: { addListener: (listener) => { listeners.installed = listener; } },
      onStartup: { addListener: (listener) => { listeners.startup = listener; } }
    },
    action: {
      setBadgeText: async (options) => { calls.push({ api: 'action.setBadgeText', options }); },
      setBadgeBackgroundColor: async (options) => {
        calls.push({ api: 'action.setBadgeBackgroundColor', options });
      }
    },
    proxy: {
      settings: {
        set: async (options) => { calls.push({ api: 'proxy.set', options }); },
        clear: async (options) => { calls.push({ api: 'proxy.clear', options }); }
      }
    }
  };

  const sandbox = vm.createContext({
    console,
    chrome,
    // Platform globals the service worker relies on.
    URL,
    URLSearchParams,
    crypto: {
      // Deterministic and realm-safe; the extension only needs 16 bytes.
      getRandomValues: (array) => {
        for (let i = 0; i < array.length; i++) array[i] = (i * 37 + 11) % 256;
        return array;
      }
    },
    fetch: async (url) => {
      fetchCalls.push(String(url));
      throw new Error('network access must not happen in tests');
    },
    setTimeout: (fn, ms) => {
      scheduled.push(ms);
      return scheduled.length;
    },
    clearTimeout: () => {},
    __storage: storage
  });
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;

  const loadedScripts = [];
  sandbox.importScripts = (...files) => {
    for (const file of files) {
      const absolute = path.join(EXTENSION_ROOT, file);
      // Record POSIX-style paths so assertions stay identical on Windows and Linux.
      loadedScripts.push(path.relative(EXTENSION_ROOT, absolute).split(path.sep).join('/'));
      vm.runInContext(readFileSync(absolute, 'utf8'), sandbox, { filename: absolute });
    }
  };

  const run = (relative) => {
    const absolute = path.join(EXTENSION_ROOT, relative);
    vm.runInContext(readFileSync(absolute, 'utf8'), sandbox, { filename: absolute });
  };

  return { sandbox, chrome, calls, listeners, scheduled, storage, loadedScripts, fetchCalls, run };
}

/** Let queued promise chains settle. */
export async function flush(times = 6) {
  for (let i = 0; i < times; i++) await Promise.resolve();
}
