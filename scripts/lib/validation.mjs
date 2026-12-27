/**
 * Static validation for the packed extension.
 *
 * Everything here is a rule a browser or a reviewer would otherwise discover
 * only at load time (or worse: at install time in the Web Store). The test
 * suite runs this module so a broken manifest, an unbalanced locale file or a
 * leaked credential fails the build instead of shipping.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

export const REPO_ROOT = path.resolve(import.meta.dirname, '..', '..');
export const EXTENSION_ROOT = path.join(REPO_ROOT, 'cookie-assassin');

const MAX_FILE_BYTES = 250 * 1024;

/** Patterns that must never appear in a public repository. */
export const SENSITIVE_PATTERNS = [
  { name: 'email address', pattern: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/ },
  { name: 'CN mobile number', pattern: /(?<!\d)1[3-9]\d{9}(?!\d)/ },
  { name: 'private key block', pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: 'GitHub token', pattern: /\b(gh[pousr]_[A-Za-z0-9]{20,})/ },
  { name: 'OpenAI-style key', pattern: /\bsk-[A-Za-z0-9]{16,}/ },
  { name: 'AWS access key', pattern: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'absolute user path', pattern: /[A-Za-z]:\\\\Users\\\\|\/Users\/[a-z0-9._-]+\/|\/home\/[a-z0-9._-]+\// }
];

/** Files that are not part of the shipped package. */
const NON_SHIPPED = new Set(['.git', 'node_modules', 'tests', 'scripts', '.github']);

/**
 * @param {string} dir
 * @returns {string[]} All files under dir, relative to the repository root.
 */
export function listRepoFiles(dir = REPO_ROOT) {
  const out = [];
  const walk = (current) => {
    for (const name of readdirSync(current)) {
      if (NON_SHIPPED.has(name)) continue;
      const absolute = path.join(current, name);
      const stats = statSync(absolute);
      if (stats.isDirectory()) walk(absolute);
      else out.push(path.relative(REPO_ROOT, absolute));
    }
  };
  walk(dir);
  return out.sort();
}

/**
 * @param {string[]} files
 * @returns {string[]} Absolute paths of every shipped extension file.
 */
export function listExtensionFiles(files = listRepoFiles(EXTENSION_ROOT)) {
  return files.filter((file) => file.startsWith('cookie-assassin' + path.sep)).map((file) => path.join(REPO_ROOT, file));
}

function readJson(absolute) {
  return JSON.parse(readFileSync(absolute, 'utf8'));
}

function collectMatches(text, regex) {
  const out = [];
  for (const match of text.matchAll(regex)) out.push(match[1]);
  return out;
}

/**
 * Run every static check.
 * @returns {{errors:string[], warnings:string[], stats:object}}
 */
export function runValidation() {
  const errors = [];
  const warnings = [];
  const files = listRepoFiles();
  const extensionFiles = files.filter((file) => file.startsWith('cookie-assassin' + path.sep));

  // ---- 1. Manifest ---------------------------------------------------------
  const manifestPath = path.join(EXTENSION_ROOT, 'manifest.json');
  let manifest;
  try {
    manifest = readJson(manifestPath);
  } catch (err) {
    return { errors: ['manifest.json is not valid JSON: ' + err.message], warnings, stats: {} };
  }

  if (manifest.manifest_version !== 3) errors.push('manifest_version must be 3');
  if (!/^\d+\.\d+\.\d+$/.test(String(manifest.version || ''))) errors.push('version must be semver x.y.z');

  const packageJson = readJson(path.join(REPO_ROOT, 'package.json'));
  if (packageJson.version !== manifest.version) {
    errors.push(`package.json version (${packageJson.version}) must match manifest version (${manifest.version})`);
  }

  const expectedPermissions = ['cookies', 'declarativeNetRequest', 'proxy', 'scripting', 'storage', 'webNavigation'];
  const permissions = [...(manifest.permissions || [])].sort();
  if (JSON.stringify(permissions) !== JSON.stringify(expectedPermissions)) {
    errors.push(`permissions mismatch: ${JSON.stringify(permissions)}`);
  }
  if (!Array.isArray(manifest.host_permissions) || !manifest.host_permissions.length) {
    errors.push('host_permissions must be declared');
  }
  if ((manifest.host_permissions || []).some((pattern) => pattern === '<all_urls>')) {
    warnings.push('host_permissions uses <all_urls>; *://*/* is narrower');
  }

  const referenced = [];
  const worker = manifest.background && manifest.background.service_worker;
  if (!worker) errors.push('background.service_worker is missing');
  else referenced.push(worker);

  const popupPath = manifest.action && manifest.action.default_popup;
  if (!popupPath) errors.push('action.default_popup is missing');
  else referenced.push(popupPath);

  for (const script of manifest.content_scripts || []) {
    if (!Array.isArray(script.matches) || !script.matches.length) errors.push('content_scripts entry without matches');
    for (const file of script.js || []) referenced.push(file);
    if (script.matches && script.matches.some((match) => match === '<all_urls>')) {
      warnings.push('content_scripts uses <all_urls>');
    }
  }

  for (const relative of referenced) {
    const absolute = path.join(EXTENSION_ROOT, relative);
    try {
      statSync(absolute);
    } catch (err) {
      errors.push(`manifest references a missing file: ${relative}`);
    }
  }

  // ---- 2. Locales ----------------------------------------------------------
  const localesDir = path.join(EXTENSION_ROOT, '_locales');
  let localeNames = [];
  try {
    localeNames = readdirSync(localesDir);
  } catch (err) {
    errors.push('_locales directory is missing');
  }
  if (!localeNames.includes(manifest.default_locale || 'en')) {
    errors.push('default_locale has no messages.json');
  }

  const locales = {};
  for (const locale of localeNames) {
    const file = path.join(localesDir, locale, 'messages.json');
    try {
      locales[locale] = readJson(file);
    } catch (err) {
      errors.push(`_locales/${locale}/messages.json is invalid JSON: ${err.message}`);
    }
  }

  const localeKeys = Object.keys(locales);
  const referenceKeys = Object.keys(locales[localeKeys[0]] || {}).sort();
  for (const locale of localeKeys.slice(1)) {
    const current = Object.keys(locales[locale]).sort();
    if (JSON.stringify(current) !== JSON.stringify(referenceKeys)) {
      const missing = referenceKeys.filter((key) => !current.includes(key));
      const extra = current.filter((key) => !referenceKeys.includes(key));
      errors.push(`locale ${locale} differs from ${localeKeys[0]}: missing=${missing} extra=${extra}`);
    }
  }
  for (const locale of localeKeys) {
    for (const [key, entry] of Object.entries(locales[locale])) {
      if (!entry || typeof entry.message !== 'string' || !entry.message.trim()) {
        errors.push(`locale ${locale}: "${key}" has an empty message`);
      }
    }
  }

  // ---- 3. i18n usage -------------------------------------------------------
  const popupHtml = readFileSync(path.join(EXTENSION_ROOT, 'src/popup/popup.html'), 'utf8');
  const popupJs = readFileSync(path.join(EXTENSION_ROOT, 'src/popup/popup.js'), 'utf8');
  const manifestText = readFileSync(manifestPath, 'utf8');

  const usedKeys = new Set([
    ...collectMatches(manifestText, /__MSG_([A-Za-z0-9_]+)__/g),
    ...collectMatches(popupHtml, /data-i18n="([A-Za-z0-9_]+)"/g),
    ...collectMatches(popupJs, /\bt\(\s*'([A-Za-z0-9_]+)'/g),
    // Indirect lookups: { nameKey: 'catPrivacy' } and TYPE_LABEL_KEY tables.
    ...collectMatches(popupJs, /nameKey:\s*'([A-Za-z0-9_]+)'/g),
    ...collectMatches(
      popupJs,
      /(TYPE_LABEL_KEY\s*=\s*\{[^}]*\})/g
    ).flatMap((block) => collectMatches(block, /:\s*'([A-Za-z0-9_]+)'/g))
  ]);

  for (const locale of localeKeys) {
    for (const key of usedKeys) {
      if (!(key in locales[locale])) errors.push(`locale ${locale} is missing used key "${key}"`);
    }
    for (const key of Object.keys(locales[locale])) {
      if (!usedKeys.has(key)) warnings.push(`locale ${locale}: unused key "${key}"`);
    }
  }

  // ---- 4. DOM contract -----------------------------------------------------
  const htmlIds = new Set(collectMatches(popupHtml, /\sid="([^"]+)"/g));
  for (const id of collectMatches(popupJs, /getElementById\(\s*'([^']+)'\s*\)/g)) {
    if (!htmlIds.has(id)) errors.push(`popup.js queries #${id} which popup.html does not define`);
  }

  for (const src of collectMatches(popupHtml, /<script[^>]*src="([^"]+)"/g)) {
    const absolute = path.resolve(path.join(EXTENSION_ROOT, 'src/popup'), src);
    try {
      statSync(absolute);
    } catch (err) {
      errors.push(`popup.html loads a missing script: ${src}`);
    }
    if (/^https?:/i.test(src)) errors.push(`popup.html loads a remote script: ${src}`);
  }

  // ---- 5. Syntax -----------------------------------------------------------
  for (const absolute of listExtensionFiles(extensionFiles)) {
    if (!absolute.endsWith('.js')) continue;
    const code = readFileSync(absolute, 'utf8');
    try {
      new vm.Script(code, { filename: absolute });
    } catch (err) {
      errors.push(`syntax error in ${path.relative(REPO_ROOT, absolute)}: ${err.message}`);
    }
    if (/^\s*(import|export)\s/m.test(code)) {
      errors.push(`${path.relative(REPO_ROOT, absolute)} uses ES module syntax; extension scripts are classic scripts`);
    }
  }

  // ---- 6. Size -------------------------------------------------------------
  for (const absolute of listExtensionFiles(extensionFiles)) {
    const { size } = statSync(absolute);
    if (size > MAX_FILE_BYTES) errors.push(`${path.relative(REPO_ROOT, absolute)} is ${size} bytes (limit ${MAX_FILE_BYTES})`);
  }

  // ---- 7. Dangerous APIs ---------------------------------------------------
  for (const absolute of listExtensionFiles(extensionFiles)) {
    if (!/\.(js|html)$/.test(absolute)) continue;
    const code = readFileSync(absolute, 'utf8');
    const relative = path.relative(REPO_ROOT, absolute);
    if (/\.innerHTML\s*=/.test(code)) errors.push(`${relative} assigns innerHTML (use textContent)`);
    if (/\beval\s*\(/.test(code)) errors.push(`${relative} calls eval()`);
    if (/new\s+Function\s*\(/.test(code)) errors.push(`${relative} calls new Function()`);
    if (/document\.write\s*\(/.test(code)) errors.push(`${relative} calls document.write()`);
    if (/dangerouslySetInnerHTML/.test(code)) errors.push(`${relative} uses dangerouslySetInnerHTML`);
  }

  // ---- 8. Secrets and personal data ---------------------------------------
  for (const file of listRepoFiles()) {
    if (!/\.(js|mjs|json|html|css|md|yml|yaml|txt)$/.test(file)) continue;
    const text = readFileSync(path.join(REPO_ROOT, file), 'utf8');
    for (const rule of SENSITIVE_PATTERNS) {
      if (rule.pattern.test(text)) errors.push(`${file} contains a possible ${rule.name}`);
    }
    if (/api\.ipify\.org/.test(text) && !/docs|README|CHANGELOG/i.test(text)) {
      // The IP echo endpoint is allowed, but only behind the explicit opt-in.
      if (!/rotateOnNetworkChange/.test(text)) {
        errors.push(`${file} calls an external IP service without an opt-in guard`);
      }
    }
  }

  // ---- 9. Single source of truth -----------------------------------------
  const shippedCodeFiles = listRepoFiles().filter(
    (file) => file.startsWith('cookie-assassin' + path.sep) && file.endsWith('.js')
  );

  /** Strip whole-line and trailing comments so prose about old bugs cannot fail the check. */
  const stripComments = (code) =>
    code
      .split('\n')
      .map((line) => line.replace(/\s\/\/.*$/, ''))
      .filter((line) => !/^\s*(\*|\/\*)/.test(line))
      .join('\n');

  const allCode = shippedCodeFiles
    .map((file) => stripComments(readFileSync(path.join(REPO_ROOT, file), 'utf8')))
    .join('\n');

  if (/indexOf\(\s*'(bank|pay|gov\.cn|alipay|taobao\.com)'/.test(allCode)) {
    errors.push('a legacy substring trust check is still present');
  }
  if (/injector\.js/.test(allCode)) errors.push('a reference to the removed injector.js remains');
  const trustDeclarations = (allCode.match(/TRUSTED_DOMAINS\s*=\s*\[/g) || []).length;
  if (trustDeclarations !== 1) errors.push(`the trusted domain list must be declared exactly once (found ${trustDeclarations})`);

  // ---- 10. Repository hygiene --------------------------------------------
  for (const required of ['LICENSE', 'README.md', 'package.json', 'cookie-assassin/manifest.json']) {
    try {
      statSync(path.join(REPO_ROOT, required));
    } catch (err) {
      errors.push(`missing required repository file: ${required}`);
    }
  }
  const readme = readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');
  if (!/developer\.mozilla\.org/.test(readme)) errors.push('README.md must reference the MDN documentation');
  if (!/## Testing/i.test(readme)) warnings.push('README.md has no Testing section');

  return {
    errors,
    warnings,
    stats: {
      shippedFiles: listExtensionFiles(extensionFiles).length,
      locales: localeKeys.length,
      i18nKeys: referenceKeys.length,
      usedKeys: usedKeys.size
    }
  };
}
