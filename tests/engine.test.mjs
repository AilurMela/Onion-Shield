import assert from 'node:assert/strict';
import test from 'node:test';
import { loadCore, plain } from './helpers/load-core.mjs';

const { CA } = loadCore(['src/core/engine.js']);
const {
  TRACKER_DOMAINS,
  buildDnrRules,
  pickAutoThreats,
  shouldAutoClean,
  badgeFor,
  buildCookieRestorePayload,
  matchRollbackCandidates,
  buildCleanPlan,
  validateProxyConfig
} = CA.engine;

const VALID_RESOURCE_TYPES = new Set([
  'main_frame',
  'sub_frame',
  'stylesheet',
  'script',
  'image',
  'font',
  'object',
  'xmlhttprequest',
  'ping',
  'csp_report',
  'media',
  'websocket',
  'webtransport',
  'webbundle',
  'other'
]);

test('DNR rules are valid, unique and scoped to third-party requests', () => {
  const rules = buildDnrRules();
  assert.equal(rules.length, TRACKER_DOMAINS.length * 2);

  const ids = rules.map((rule) => rule.id);
  assert.equal(new Set(ids).size, ids.length, 'rule ids must be unique');

  const blockRules = rules.filter((rule) => rule.action.type === 'block');
  const headerRules = rules.filter((rule) => rule.action.type === 'modifyHeaders');
  assert.equal(blockRules.length, TRACKER_DOMAINS.length);
  assert.equal(headerRules.length, TRACKER_DOMAINS.length);

  for (const rule of rules) {
    assert.ok(Number.isInteger(rule.id) && rule.id > 0);
    assert.ok(Number.isInteger(rule.priority));
    assert.equal(rule.condition.domainType, 'thirdParty', 'first-party navigation must still work');
    assert.equal(rule.condition.requestDomains.length, 1);
    assert.ok(rule.condition.resourceTypes.length > 0);
    for (const type of rule.condition.resourceTypes) {
      assert.ok(VALID_RESOURCE_TYPES.has(type), `unknown resource type: ${type}`);
    }
  }

  for (const rule of headerRules) {
    assert.deepEqual(plain(rule.action.requestHeaders), [{ header: 'Referer', operation: 'remove' }]);
  }
});

test('buildDnrRules accepts a custom domain list and rejects nothing silently', () => {
  const rules = buildDnrRules(['example-tracker.test']);
  assert.equal(rules.length, 2);
  assert.deepEqual(plain(rules[0].condition.requestDomains), ['example-tracker.test']);
});

test('pickAutoThreats selects only unlocked privacy items above the threshold', () => {
  const items = [
    { key: 'a', category: 'privacy', score: 80, locked: false },
    { key: 'b', category: 'privacy', score: 69, locked: false },
    { key: 'c', category: 'privacy', score: 100, locked: true },
    { key: 'd', category: 'junk', score: 40, locked: false },
    { key: 'e', category: 'assets', score: 0, locked: false },
    null
  ];
  const selected = pickAutoThreats(items, 70);
  assert.deepEqual(
    plain(selected.map((item) => item.key)),
    ['a']
  );
  assert.deepEqual(plain(pickAutoThreats(undefined, 70)), []);
});

test('shouldAutoClean is blocked on trusted and signed-in sites', () => {
  const threats = [{ key: 'a' }];
  assert.equal(shouldAutoClean({ tier: 'fragmented', locked: false }, threats), true);
  assert.equal(shouldAutoClean({ tier: 'frozen', locked: true }, threats), false);
  assert.equal(shouldAutoClean({ tier: 'high-trust', locked: true }, threats), false);
  assert.equal(shouldAutoClean({ tier: 'frozen', locked: false }, threats), false, 'tier alone must block');
  assert.equal(shouldAutoClean(null, threats), false);
  assert.equal(shouldAutoClean({ tier: 'fragmented', locked: false }, []), false);
});

test('badgeFor reports the most severe category', () => {
  assert.deepEqual(plain(badgeFor([])), { text: '', color: '#FF0080' });
  assert.deepEqual(plain(badgeFor([{ category: 'junk' }])), { text: '1', color: '#F59E0B' });
  assert.deepEqual(plain(badgeFor([{ category: 'junk' }, { category: 'privacy' }, { category: 'privacy' }])), {
    text: '2',
    color: '#FF0080'
  });
  assert.deepEqual(plain(badgeFor([{ category: 'assets' }])), { text: '', color: '#FF0080' });
});

test('buildCookieRestorePayload keeps every cookie attribute', () => {
  let payload = buildCookieRestorePayload({
    domain: '.shop.example',
    hostOnly: false,
    path: '/checkout',
    secure: true,
    httpOnly: true,
    sameSite: 'lax',
    expirationDate: 1893456000,
    name: 'sid',
    value: 'abc123',
    storeId: '0'
  });
  payload = plain(payload);
  assert.equal(payload.url, 'https://shop.example/checkout');
  assert.equal(payload.domain, 'shop.example');
  assert.equal(payload.path, '/checkout');
  assert.equal(payload.secure, true);
  assert.equal(payload.httpOnly, true);
  assert.equal(payload.sameSite, 'lax');
  assert.equal(payload.expirationDate, 1893456000);
  assert.equal(payload.storeId, '0');
  assert.equal(payload.name, 'sid');
  assert.equal(payload.value, 'abc123');
});

test('buildCookieRestorePayload keeps host-only cookies host-only', () => {
  const payload = buildCookieRestorePayload({
    domain: 'shop.example',
    hostOnly: true,
    path: '/',
    secure: false,
    httpOnly: false,
    name: '_ga',
    value: 'GA1.2.1'
  });
  assert.equal(plain(payload).domain, undefined, 'a host-only cookie must not be widened');
  assert.equal(payload.url, 'http://shop.example/');
  assert.equal(plain(payload).secure, undefined);
  assert.equal(plain(payload).httpOnly, undefined);
  assert.equal(plain(payload).sameSite, undefined);
});

test('buildCookieRestorePayload normalises hostile input', () => {
  assert.equal(buildCookieRestorePayload(null), null);
  assert.equal(buildCookieRestorePayload({ name: '' }), null);
  assert.equal(buildCookieRestorePayload({ name: 'x' }), null, 'a cookie without a domain cannot be restored');

  const payload = plain(buildCookieRestorePayload({ name: 'k', domain: 'shop.example', path: 'relative', value: null }));
  assert.equal(payload.path, '/', 'an invalid path must fall back to root');
  assert.equal(payload.url, 'http://shop.example/');
  assert.equal(payload.value, '');
  assert.equal(payload.sameSite, undefined, "'unspecified' must not be written back");
});

test('matchRollbackCandidates ignores short keys and matches literally', () => {
  const entries = [{ key: 'session_abc' }, { key: 'id' }, { key: 'a' }, { key: 'ga_track' }, { key: 'other' }];
  const blamed = matchRollbackCandidates(['Uncaught: session_abc missing; ga_track 401'], entries);
  assert.deepEqual(
    plain(blamed.map((entry) => entry.key)),
    ['session_abc', 'ga_track']
  );
  assert.deepEqual(plain(matchRollbackCandidates([], entries)), []);
  assert.deepEqual(plain(matchRollbackCandidates(null, entries)), []);
});

test('buildCleanPlan splits the selection by storage type', () => {
  const items = [
    { id: 'cookie::a::/', type: 'cookie' },
    { id: 'ls::b', type: 'localStorage' },
    { id: 'ss::c', type: 'sessionStorage' },
    { id: 'ls::d', type: 'localStorage' }
  ];
  const plan = buildCleanPlan(items, ['cookie::a::/', 'ss::c', 'missing']);
  assert.deepEqual(plain(plan.cookies.map((item) => item.id)), ['cookie::a::/']);
  assert.deepEqual(plain(plan.storage.map((item) => item.id)), ['ss::c']);
  assert.deepEqual(plain(buildCleanPlan(items, [])), { cookies: [], storage: [] });
  assert.deepEqual(plain(buildCleanPlan(undefined, ['ls::b'])), { cookies: [], storage: [] });
});

test('validateProxyConfig accepts only well-formed settings', () => {
  assert.deepEqual(plain(validateProxyConfig({ mode: 'direct' })), { ok: true, value: { mode: 'direct' } });

  const fixed = validateProxyConfig({ mode: 'fixed_servers', scheme: 'socks5', host: '127.0.0.1', port: 1080 });
  assert.equal(fixed.ok, true);
  assert.deepEqual(plain(fixed.value), {
    mode: 'fixed_servers',
    rules: { singleProxy: { scheme: 'socks5', host: '127.0.0.1', port: 1080 } }
  });

  const ipv6 = validateProxyConfig({ mode: 'fixed_servers', host: '[::1]', port: '8080' });
  assert.equal(ipv6.ok, true);

  assert.deepEqual(plain(validateProxyConfig(null)), { ok: false, error: 'unsupported-mode' });
  assert.deepEqual(plain(validateProxyConfig({ mode: 'auto_detect' })), { ok: false, error: 'unsupported-mode' });
  assert.deepEqual(plain(validateProxyConfig({ mode: 'fixed_servers', host: 'host', port: 0 })), {
    ok: false,
    error: 'invalid-port'
  });
  assert.deepEqual(plain(validateProxyConfig({ mode: 'fixed_servers', host: 'host', port: 70000 })), {
    ok: false,
    error: 'invalid-port'
  });
  assert.deepEqual(plain(validateProxyConfig({ mode: 'fixed_servers', host: 'host', port: 8080, scheme: 'ftp' })), {
    ok: false,
    error: 'unsupported-scheme'
  });
  assert.deepEqual(plain(validateProxyConfig({ mode: 'fixed_servers', host: 'bad host', port: 8080 })), {
    ok: false,
    error: 'invalid-host'
  });
  assert.deepEqual(plain(validateProxyConfig({ mode: 'fixed_servers', host: '', port: 8080 })), {
    ok: false,
    error: 'invalid-host'
  });
});
