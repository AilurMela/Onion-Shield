import assert from 'node:assert/strict';
import test from 'node:test';
import { loadCore, plain } from './helpers/load-core.mjs';

const { CA } = loadCore(['src/core/trust.js']);
const { normalizeHost, isHighTrustHost, resolveTier, hasSessionCookie, TRUSTED_DOMAINS } = CA.trust;

test('normalizeHost strips scheme, port, credentials, trailing dot and case', () => {
  assert.equal(normalizeHost('HTTPS://User:pw@Example.COM:8443/path?q=1'), 'example.com');
  assert.equal(normalizeHost('example.com.'), 'example.com');
  assert.equal(normalizeHost('  Example.com  '), 'example.com');
  assert.equal(normalizeHost(null), '');
  assert.equal(normalizeHost(undefined), '');
  assert.equal(normalizeHost(42), '42');
});

test('trusted domains match on label boundaries only', () => {
  // Real trusted hosts, including sub-domains.
  assert.equal(isHighTrustHost('icbc.com.cn'), true);
  assert.equal(isHighTrustHost('www.icbc.com.cn'), true);
  assert.equal(isHighTrustHost('login.alipay.com'), true);
  assert.equal(isHighTrustHost('gov.cn'), true);
  assert.equal(isHighTrustHost('beijing.gov.cn'), true);

  // The look-alikes that the old substring check accepted.
  assert.equal(isHighTrustHost('evilbank.com'), false);
  assert.equal(isHighTrustHost('my-bank.example'), false);
  assert.equal(isHighTrustHost('papaya.com'), false, "'pay' must not match");
  assert.equal(isHighTrustHost('notgov.cn'), false);
  assert.equal(isHighTrustHost('gov.cn.attacker.example'), false);
  assert.equal(isHighTrustHost('alipay.com.evil.example'), false);
  assert.equal(isHighTrustHost(''), false);
});

test('trusted domain list is stable and lowercase', () => {
  assert.ok(TRUSTED_DOMAINS.length >= 10);
  for (const domain of TRUSTED_DOMAINS) {
    assert.equal(domain, domain.toLowerCase());
    assert.ok(!domain.startsWith('.'));
    assert.ok(!domain.includes('://'));
  }
  assert.equal(new Set(TRUSTED_DOMAINS).size, TRUSTED_DOMAINS.length);
});

test('resolveTier: high-trust wins over every override', () => {
  assert.deepEqual(plain(resolveTier({ hostname: 'www.icbc.com.cn', override: 'force' })), {
    tier: 'high-trust',
    locked: true
  });
});

test('resolveTier honours explicit overrides', () => {
  assert.deepEqual(plain(resolveTier({ hostname: 'shop.example', override: 'trust', hasSession: false })), {
    tier: 'frozen',
    locked: true
  });
  assert.deepEqual(plain(resolveTier({ hostname: 'shop.example', override: 'force', hasSession: true })), {
    tier: 'fragmented',
    locked: false
  });
});

test('resolveTier auto mode follows session presence', () => {
  assert.deepEqual(plain(resolveTier({ hostname: 'shop.example', hasSession: true })), { tier: 'frozen', locked: true });
  assert.deepEqual(plain(resolveTier({ hostname: 'shop.example', hasSession: false })), {
    tier: 'fragmented',
    locked: false
  });
  // Unknown/absent input must fail closed (no spoofing, no auto-clean).
  assert.deepEqual(plain(resolveTier()), { tier: 'fragmented', locked: false });
  assert.deepEqual(plain(resolveTier({ hostname: 'shop.example', override: 'nonsense' })), {
    tier: 'fragmented',
    locked: false
  });
});

test('hasSessionCookie recognises common session cookie names', () => {
  assert.equal(hasSessionCookie([{ name: 'sid' }]), true);
  assert.equal(hasSessionCookie([{ name: 'PHPSESSID' }]), true);
  assert.equal(hasSessionCookie([{ name: 'auth_token' }]), true);
  assert.equal(hasSessionCookie([{ name: 'JWT' }]), true);
  assert.equal(hasSessionCookie([{ name: 'theme' }, { name: 'lang' }]), false);
  assert.equal(hasSessionCookie([]), false);
  assert.equal(hasSessionCookie(null), false);
  assert.equal(hasSessionCookie([null, { name: '' }]), false);
});
