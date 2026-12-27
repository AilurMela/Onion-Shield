import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { EXTENSION_ROOT, plain } from './helpers/load-core.mjs';
import { createHarness, flush } from './helpers/extension-harness.mjs';

/** Loads the service worker against the chrome harness. */
function bootWorker() {
  const harness = createHarness();
  harness.run('src/background/service-worker.js');
  return harness;
}

test('service worker loads its five dependencies, all of which exist', () => {
  const harness = bootWorker();
  assert.deepEqual(harness.loadedScripts, [
    'src/core/trust.js',
    'src/core/classifier.js',
    'src/core/engine.js',
    'src/core/identity.js',
    'src/background/proxy-controller.js'
  ]);
  for (const script of harness.loadedScripts) {
    assert.ok(existsSync(path.join(EXTENSION_ROOT, script)), script);
  }
  assert.ok(harness.sandbox.CA.trust);
  assert.ok(harness.sandbox.CA.engine);
  assert.ok(harness.sandbox.ProxyController);
});

test('service worker registers listeners for the lifecycle it needs', () => {
  const harness = bootWorker();
  for (const name of ['committed', 'completed', 'installed', 'startup']) {
    assert.equal(typeof harness.listeners[name], 'function', `missing ${name} listener`);
  }
});

test('installing registers third-party-scoped DNR rules', async () => {
  const harness = bootWorker();
  harness.listeners.installed();
  await flush();

  const call = harness.calls.find((entry) => entry.api === 'declarativeNetRequest.updateDynamicRules');
  assert.ok(call, 'updateDynamicRules was never called');
  const { addRules, removeRuleIds } = call.options;
  assert.ok(addRules.length > 0);
  assert.deepEqual(plain(removeRuleIds), []);
  for (const rule of addRules) {
    assert.equal(rule.condition.domainType, 'thirdParty');
    assert.ok(Array.isArray(rule.condition.requestDomains));
  }
});

test('committed navigation publishes a read-only identity into the MAIN world', async () => {
  const harness = bootWorker();
  await harness.listeners.committed({ frameId: 0, tabId: 7, url: 'https://news.example/article' });
  await flush(12);

  const call = harness.calls.find((entry) => entry.api === 'scripting.executeScript');
  assert.ok(call, 'identity injection was never attempted');
  assert.equal(call.options.world, 'MAIN');
  assert.equal(call.options.injectImmediately, true);
  assert.deepEqual(plain(call.options.target), { tabId: 7 });

  const [identity] = call.options.args;
  assert.match(identity.seed, /^[0-9a-f]{32}$/);
  assert.equal(typeof identity.profile.cores, 'number');
  assert.ok(typeof identity.tier === 'string');
  assert.equal(identity.locked, identity.tier !== 'fragmented');
});

test('sub-frames and non-http navigations are ignored', async () => {
  const harness = bootWorker();
  await harness.listeners.committed({ frameId: 1, tabId: 7, url: 'https://news.example/' });
  await harness.listeners.committed({ frameId: 0, tabId: 7, url: 'chrome://settings' });
  await harness.listeners.committed({ frameId: 0, tabId: 7, url: 'about:blank' });
  await flush();
  assert.equal(harness.calls.length, 0);
});

test('completed navigation schedules exactly one delayed audit, and skips non-http pages', () => {
  const harness = bootWorker();
  harness.listeners.completed({ frameId: 0, tabId: 9, url: 'https://shop.example/cart' });
  assert.deepEqual(harness.scheduled, [2000]);

  harness.listeners.completed({ frameId: 0, tabId: 9, url: 'file:///etc/passwd' });
  harness.listeners.completed({ frameId: 3, tabId: 9, url: 'https://shop.example/iframe' });
  assert.deepEqual(harness.scheduled, [2000], 'only the top-level http page may be audited');
});

test('the high-trust path never asks for spoofing', async () => {
  const harness = bootWorker();
  await harness.listeners.committed({ frameId: 0, tabId: 3, url: 'https://www.icbc.com.cn/login' });
  await flush(12);
  const call = harness.calls.find((entry) => entry.api === 'scripting.executeScript');
  assert.equal(call.options.args[0].tier, 'high-trust');
  assert.equal(call.options.args[0].locked, true);
});

test('proxy settings are only touched when the user opted in', async () => {
  const harness = bootWorker();
  await harness.sandbox.ProxyController.applyProxySettings();
  assert.equal(harness.calls.filter((entry) => entry.api === 'proxy.set').length, 0);

  harness.storage.local.proxyConfig = { enabled: true, mode: 'fixed_servers', host: '127.0.0.1', port: 1080 };
  const enabled = await harness.sandbox.ProxyController.applyProxySettings();
  assert.equal(enabled.applied, true);
  const setCall = harness.calls.find((entry) => entry.api === 'proxy.set');
  assert.deepEqual(plain(setCall.options.value.rules.singleProxy), {
    scheme: 'http',
    host: '127.0.0.1',
    port: 1080
  });

  harness.storage.local.proxyConfig = { enabled: true, mode: 'fixed_servers', host: 'nope nope', port: 1080 };
  const rejectedHost = await harness.sandbox.ProxyController.applyProxySettings();
  assert.deepEqual(plain(rejectedHost), { applied: false, error: 'invalid-host' });

  harness.storage.local.proxyConfig = { enabled: true, mode: 'fixed_servers', host: '127.0.0.1', port: 0 };
  const rejectedPort = await harness.sandbox.ProxyController.applyProxySettings();
  assert.deepEqual(plain(rejectedPort), { applied: false, error: 'invalid-port' });
});

test('identity lookup never reaches the network unless rotation is enabled', async () => {
  const harness = bootWorker();
  const identity = await harness.sandbox.ProxyController.ensureIdentity();
  assert.match(identity.seed, /^[0-9a-f]{32}$/);
  assert.deepEqual(harness.fetchCalls, [], 'no request may be made by default');

  const cached = await harness.sandbox.ProxyController.ensureIdentity();
  assert.equal(cached.seed, identity.seed, 'the identity must be stable within a session');

  // Only the explicit opt-in may cause the IP echo request. The mock fetch
  // throws, so this also proves a failed lookup cannot break the identity.
  harness.storage.local.rotation = { rotateOnNetworkChange: true };
  const afterOptIn = await harness.sandbox.ProxyController.ensureIdentity();
  assert.equal(harness.fetchCalls.length, 1);
  assert.equal(afterOptIn.seed, identity.seed);
});
