import assert from 'node:assert/strict';
import test from 'node:test';
import { runValidation } from '../scripts/lib/validation.mjs';

const result = runValidation();

test('the shipped package passes every static rule', () => {
  assert.deepEqual(result.errors, [], 'static validation errors:\n' + result.errors.join('\n'));
});

test('validation has meaningful coverage', () => {
  assert.ok(result.stats.shippedFiles >= 12, `only ${result.stats.shippedFiles} shipped files`);
  assert.equal(result.stats.locales, 2);
  assert.ok(result.stats.i18nKeys >= 25);
  assert.equal(result.stats.usedKeys, result.stats.i18nKeys, 'every locale key should be used by the UI');
});
