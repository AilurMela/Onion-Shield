import assert from 'node:assert/strict';
import test from 'node:test';
import { loadCore } from './helpers/load-core.mjs';

const { CA } = loadCore(['src/core/classifier.js']);
const { classify, shannonEntropy, looksLikeJwt, structuralAsset, junkRule, applyWhitelist, CONFIG } = CA.classifier;

const NOW = Date.UTC(2026, 11, 27, 12, 0, 0);

test('shannonEntropy matches known values', () => {
  assert.equal(shannonEntropy(''), 0);
  assert.equal(shannonEntropy('aaaa'), 0);
  assert.equal(shannonEntropy('ab'), 1);
  assert.equal(Number(shannonEntropy('abcd').toFixed(6)), 2);
  // Random-looking identifiers carry more entropy than natural text.
  assert.ok(shannonEntropy('a1b2c3d4e5f6g7h8i9j0k1l2m3n4') > shannonEntropy('the quick brown fox jumps'));
});

test('JWT-shaped values are locked assets, never auto-cleaned', () => {
  const jwt =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  assert.equal(looksLikeJwt(jwt), true);
  const verdict = classify('anything', jwt);
  assert.equal(verdict.category, 'assets');
  assert.equal(verdict.locked, true);
  assert.equal(verdict.score, 0);
});

test('JSON application state is a locked asset', () => {
  assert.equal(structuralAsset('{"url":"/cart","title":"Cart"}'), true);
  assert.equal(structuralAsset('{"a":1}'), false);
  assert.equal(structuralAsset('not json'), false);
  assert.equal(structuralAsset('[{"productId":9}]'), true);
  assert.equal(structuralAsset(''), false);
  // Oversized payloads are never parsed.
  assert.equal(structuralAsset('{"url":"' + 'x'.repeat(CONFIG.jsonParseCap) + '"}'), false);

  const verdict = classify('state', '{"url":"/checkout","price":12}');
  assert.equal(verdict.category, 'assets');
  assert.equal(verdict.locked, true);
});

test('tracking cookie keys are privacy threats at or above the floor', () => {
  for (const key of ['_ga', '_ga_ABC123', 'utm_source', 'gclid', 'fbclid', 'muid', 'deviceId']) {
    const verdict = classify(key, 'v');
    assert.equal(verdict.category, 'privacy', key);
    assert.ok(verdict.score >= CONFIG.privacyFloor, key);
    assert.equal(verdict.locked, false, key);
  }
});

test('high entropy alone is not enough: natural language stays untouched', () => {
  const prose =
    'Cookie-Assassin keeps every decision local, which means this sentence is long but perfectly ordinary and must never be deleted.';
  const verdict = classify('note', prose);
  assert.notEqual(verdict.category, 'privacy');
  assert.equal(verdict.score, 0);
});

test('an entropy-only identifier is reviewable but never auto-cleaned', () => {
  const token = 'aB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3';
  const verdict = classify('cid', token);
  // Random-looking values are also how CSRF/session tokens look, so entropy
  // alone may flag an item for review but never authorises deletion.
  assert.equal(verdict.category, 'privacy');
  assert.equal(verdict.score, 45);
  assert.ok(verdict.score >= CONFIG.privacyFloor);
  assert.ok(verdict.score < CONFIG.autoCleanThreshold);
  assert.equal(verdict.locked, false);
  assert.ok(verdict.matchedRule.includes('opaque-high-entropy'));
});

test('a tracking key name is high-confidence and passes the auto-clean gate', () => {
  const verdict = classify('_ga', 'GA1.2.123456789.1234567890');
  assert.equal(verdict.category, 'privacy');
  assert.ok(verdict.score >= CONFIG.autoCleanThreshold);
});

test('coordinate payloads are always high severity', () => {
  const verdict = classify('geo', '{"latitude":39.9,"longitude":116.4}');
  // Coordinates inside JSON that carries no app keys is privacy, not state.
  assert.equal(verdict.category, 'privacy');
  assert.equal(verdict.score, 80);
  assert.ok(verdict.matchedRule.includes('sensitive-location'));
});

test('junk detection: markers, oversize and stale timestamps', () => {
  assert.equal(junkRule('theme-v1', 'dark', NOW), 'junk-key-marker');
  assert.equal(junkRule('blob', 'x'.repeat(CONFIG.oversizeThreshold + 1), NOW), 'oversized-payload');

  const twoYearsAgo = Math.floor((NOW - 2 * 365 * 24 * 3600 * 1000) / 1000);
  assert.equal(junkRule('ts', String(twoYearsAgo), NOW), 'stale-timestamp');
  assert.equal(junkRule('ts', String(twoYearsAgo * 1000), NOW), 'stale-timestamp');

  const recent = Math.floor(NOW / 1000);
  assert.equal(junkRule('ts', String(recent), NOW), null);
  assert.equal(junkRule('amount', '123', NOW), null);
  assert.equal(junkRule('blob', 'short', NOW), null);
});

test('classify returns the documented shape for every input', () => {
  const samples = [
    [null, null],
    [undefined, undefined],
    [{}, []],
    ['', ''],
    [42, 43],
    ['key', 'value'],
    ['key', 'x'.repeat(CONFIG.maxScanLen + 10)],
    ['ключ', 'значение'],
    ['emoji', '🙂🙂🙂']
  ];
  for (const [key, value] of samples) {
    const verdict = classify(key, value, { now: NOW });
    assert.ok(['assets', 'privacy', 'junk', 'none'].includes(verdict.category));
    assert.equal(typeof verdict.score, 'number');
    assert.equal(typeof verdict.matchedRule, 'string');
    assert.equal(typeof verdict.locked, 'boolean');
    assert.ok(verdict.score >= 0 && verdict.score <= 100);
  }
});

test('applyWhitelist converts a privacy threat into a locked asset', () => {
  const item = { key: '_ga', category: 'privacy', score: 60, matchedRule: 'key-pattern:_ga', locked: false };
  const kept = applyWhitelist(item, ['_ga']);
  assert.equal(kept.category, 'assets');
  assert.equal(kept.score, 0);
  assert.equal(kept.locked, true);
  assert.equal(kept.matchedRule, 'whitelist');
  // Missing whitelist must not mutate the item.
  assert.equal(applyWhitelist(item, undefined), item);
  assert.equal(item.category, 'privacy');
});

test('classification of 200 hostile values stays fast (no accidental quadratic scan)', () => {
  const hostile = 'a1B2'.repeat(CONFIG.maxScanLen / 4);
  const started = process.hrtime.bigint();
  for (let i = 0; i < 200; i++) classify('k' + i, hostile, { now: NOW });
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
  assert.ok(elapsedMs < 1500, `classification took ${elapsedMs.toFixed(0)}ms`);
});
