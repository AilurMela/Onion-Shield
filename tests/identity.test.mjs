import assert from 'node:assert/strict';
import test from 'node:test';
import { loadCore, fixedBytes, plain } from './helpers/load-core.mjs';

const { CA } = loadCore(['src/core/identity.js']);
const {
  HARDWARE_PROFILES,
  IP_CHECK_THROTTLE_MS,
  hashString,
  selectProfile,
  bytesToHex,
  createIdentity,
  planIpRotation,
  isValidSeed
} = CA.identity;

const plan = (...args) => plain(planIpRotation(...args));

const SEED_BYTES = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

test('bytesToHex renders fixed-width lowercase hex', () => {
  assert.equal(bytesToHex(SEED_BYTES), '00112233445566778899aabbccddeeff');
  assert.equal(bytesToHex([1, 2, 3]), '010203');
  assert.equal(bytesToHex([]), '');
});

test('hashString is deterministic and returns an unsigned 32-bit integer', () => {
  const a = hashString('shop.example');
  assert.equal(a, hashString('shop.example'));
  assert.notEqual(a, hashString('shop.example2'));
  for (const sample of ['', 'a', 'x'.repeat(1000), '域名']) {
    const value = hashString(sample);
    assert.ok(Number.isInteger(value));
    assert.ok(value >= 0 && value <= 0xffffffff);
  }
});

test('createIdentity derives a valid seed and a consistent profile', () => {
  const identity = createIdentity(fixedBytes(SEED_BYTES), 1700000000000);
  assert.equal(identity.seed, '00112233445566778899aabbccddeeff');
  assert.equal(isValidSeed(identity.seed), true);
  assert.equal(identity.createdAt, 1700000000000);
  assert.ok(HARDWARE_PROFILES.includes(identity.profile));
  assert.equal(identity.profileIndex, HARDWARE_PROFILES.indexOf(identity.profile));
});

test('the same seed always produces the same profile', () => {
  const first = createIdentity(fixedBytes(SEED_BYTES), 1);
  const second = createIdentity(fixedBytes(SEED_BYTES), 2);
  assert.deepEqual(first.profile, second.profile);
  assert.deepEqual(selectProfile(first.seed), first.profile);
});

test('every profile is internally plausible', () => {
  for (const profile of HARDWARE_PROFILES) {
    assert.ok([2, 4, 8, 16, 32].includes(profile.memoryGB), `odd memory value: ${profile.memoryGB}`);
    assert.ok(profile.cores >= 2 && profile.cores <= 64);
    assert.ok(profile.cores % 2 === 0, 'core counts are reported in even numbers');
    assert.equal(typeof profile.vendor, 'string');
    assert.ok(profile.renderer.startsWith('ANGLE ('));
    // The renderer must agree with the vendor it is paired with.
    assert.ok(profile.renderer.includes(profile.vendor.replace('Google Inc. (', '').replace(')', '')));
  }
});

test('createIdentity rejects malformed random sources', () => {
  assert.throws(() => createIdentity(() => [1, 2, 3]), /exactly 16 bytes/);
  assert.throws(() => createIdentity(() => null), /exactly 16 bytes/);
  assert.throws(() => createIdentity(() => new Array(16).fill(300)), /non-byte value/);
  assert.throws(() => createIdentity(() => new Array(16).fill('x')), /non-byte value/);
});

test('isValidSeed only accepts 32 lowercase hex characters', () => {
  assert.equal(isValidSeed('00112233445566778899aabbccddeeff'), true);
  assert.equal(isValidSeed('00112233445566778899AABBCCDDEEFF'), false, 'uppercase must be rejected');
  assert.equal(isValidSeed('0011'), false);
  assert.equal(isValidSeed(null), false);
  assert.equal(isValidSeed(12345678901234567890123456789012), false);
});

test('planIpRotation throttles checks and rotates on a network change', () => {
  const now = 1700000000000;
  const identity = { seed: 'a'.repeat(32), ipHash: '111' };

  // Never checked before, unknown IP -> nothing to do.
  assert.deepEqual(plan(identity, null, now, 0), { rotate: false, checked: false, ipHash: null });

  // First real check: remember the hash but keep the identity.
  assert.deepEqual(plan(identity, '111', now, 0), { rotate: false, checked: true, ipHash: '111' });

  // Inside the throttle window: skip the network entirely.
  assert.deepEqual(plan(identity, '222', now + 1000, now), {
    rotate: false,
    checked: false,
    ipHash: '222'
  });

  // After the window with a changed IP: rotate.
  assert.deepEqual(plan(identity, '222', now + IP_CHECK_THROTTLE_MS, now), {
    rotate: true,
    checked: true,
    ipHash: '222'
  });

  // After the window with the same IP: keep.
  assert.deepEqual(plan(identity, '111', now + IP_CHECK_THROTTLE_MS, now), {
    rotate: false,
    checked: true,
    ipHash: '111'
  });

  // No identity yet: create one, do not "rotate".
  assert.deepEqual(plan(null, '111', now, 0), { rotate: false, checked: true, ipHash: '111' });
});
