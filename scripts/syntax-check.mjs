#!/usr/bin/env node
/**
 * Parses every JavaScript file in the repository with the V8 parser, using the
 * correct goal symbol:
 *   - .js  -> classic script (what a browser extension actually loads)
 *   - .mjs -> ES module (tests and build scripts)
 *
 * Catches the syntax errors a browser would only report after installation.
 */
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const ROOT = path.resolve(import.meta.dirname, '..');
const SKIP = new Set(['.git', 'node_modules']);
const targets = [];

const walk = (dir) => {
  for (const name of readdirSync(dir)) {
    if (SKIP.has(name)) continue;
    const absolute = path.join(dir, name);
    if (statSync(absolute).isDirectory()) walk(absolute);
    else if (/\.(js|mjs)$/.test(name)) targets.push(absolute);
  }
};
walk(ROOT);

let failures = 0;
for (const file of targets.sort()) {
  const relative = path.relative(ROOT, file);
  try {
    if (file.endsWith('.mjs')) {
      execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' });
    } else {
      new vm.Script(readFileSync(file, 'utf8'), { filename: relative });
    }
  } catch (err) {
    failures++;
    const detail = err.stderr ? String(err.stderr).trim() : err.message;
    console.error(`syntax error: ${relative}\n  ${detail}`);
  }
}

console.log(`[syntax-check] parsed ${targets.length} file(s), ${failures} failure(s)`);
process.exit(failures ? 1 : 0);
