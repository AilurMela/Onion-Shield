/**
 * Loads the extension's dependency-free core modules inside a Node vm context.
 *
 * The core modules are classic scripts that publish themselves on
 * `globalThis.CA`, which is exactly how the service worker and the popup load
 * them. Running them in a vm context therefore exercises the real file
 * contents, not a transpiled copy.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

export const EXTENSION_ROOT = path.resolve(import.meta.dirname, '..', '..', 'cookie-assassin');

export const CORE_FILES = [
  'src/core/trust.js',
  'src/core/classifier.js',
  'src/core/engine.js',
  'src/core/identity.js'
];

/**
 * @param {string[]} [files] Paths relative to the extension root.
 * @returns {{CA: object, sandbox: object}}
 */
export function loadCore(files = CORE_FILES) {
  const sandbox = vm.createContext({ console });
  for (const relative of files) {
    const absolute = path.join(EXTENSION_ROOT, relative);
    vm.runInContext(readFileSync(absolute, 'utf8'), sandbox, { filename: absolute });
  }
  if (!sandbox.CA) throw new Error('core modules did not publish globalThis.CA');
  return { CA: sandbox.CA, sandbox };
}

/**
 * Read a file from the extension folder as text.
 * @param {string} relative
 * @returns {string}
 */
export function readExtensionFile(relative) {
  return readFileSync(path.join(EXTENSION_ROOT, relative), 'utf8');
}

/**
 * Read a file from the repository root as text.
 * @param {string} relative
 * @returns {string}
 */
export function readRepoFile(relative) {
  return readFileSync(path.resolve(import.meta.dirname, '..', '..', relative), 'utf8');
}

/**
 * Deterministic byte generator so identity tests never depend on randomness.
 * @param {number[]} values
 * @returns {() => number[]}
 */
export function fixedBytes(values) {
  return () => values.slice();
}

/**
 * Convert a value created inside a vm context into a plain host-realm value.
 *
 * `assert.deepStrictEqual` compares prototypes, and objects produced by
 * `vm.runInContext` belong to a different realm, so every structural comparison
 * goes through this helper first.
 * @template T
 * @param {T} value
 * @returns {T}
 */
export function plain(value) {
  return value === undefined ? value : JSON.parse(JSON.stringify(value));
}
