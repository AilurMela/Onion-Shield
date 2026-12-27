#!/usr/bin/env node
/**
 * CLI wrapper around the static validation rules. Exits non-zero when any check
 * fails, so CI (and a human) can run it without the test runner.
 */
import { runValidation } from './lib/validation.mjs';

const { errors, warnings, stats } = runValidation();

console.log('[validate-extension] shipped files:', stats.shippedFiles);
console.log('[validate-extension] locales:', stats.locales, 'i18n keys:', stats.i18nKeys, 'used:', stats.usedKeys);

for (const warning of warnings) console.warn('warn  ' + warning);
for (const error of errors) console.error('error ' + error);

if (errors.length) {
  console.error(`\n${errors.length} error(s), ${warnings.length} warning(s)`);
  process.exit(1);
}
console.log(`\nOK - ${warnings.length} warning(s)`);
