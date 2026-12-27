# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [6.1.0] - 2026-12-27

Security hardening and restructuring. No new features were added; several behaviours changed on purpose.

### Fixed

- **Trust matching could be spoofed.** Trust was decided with substring tests such as `hostname.indexOf('bank')`, so look-alike hosts (`evilbank.example`, `papaya.com`, `notgov.cn`) were treated as high-trust and silently lost fingerprint protection. Trust now matches on registrable-domain boundaries and the domain list is declared exactly once.
- **Automatic deletion ignored the trust tier.** A signed-in or banking site could lose its own session cookies. Auto-clean now requires the `fragmented` tier and `locked !== false`, so high-trust and session pages are never touched unattended.
- **Entropy alone triggered deletion.** A random-looking value scored enough on its own to be deleted, which hit CSRF tokens and opaque session values. Entropy now only counts for machine-shaped tokens, scores 45, and is capped below the auto-clean threshold. JWT-shaped values are locked at 0.
- **Rollback lost cookie attributes.** Restoration used `name` + `value` only, downgrading `HttpOnly`, `SameSite`, domain and expiry. The restore payload now carries url, domain (without a leading dot, host-only stays host-only), path, secure, httpOnly, sameSite, expirationDate and storeId.
- **Rollback matched on substrings.** Keys shorter than four characters (for example `id`) matched almost any error message. Short keys are now ignored.
- **The privacy extension leaked the IP address.** Every navigation burst called an external IP echo service. Network egress is now opt-in, throttled to one request per five minutes, and off by default.
- **DNR rules were not third-party scoped.** Visiting a tracker's own site first-party was blocked. Both rule families now declare `domainType: 'thirdParty'`.
- **Canvas noise polluted the real canvas.** `putImageData` wrote noise back into the page's canvas, so screenshots and downloads were adulterated. Noise is now applied to a detached copy; the visible canvas is untouched.
- **WebGL2 was not covered** and referenced constants that do not exist. Both WebGL and WebGL2 prototypes are patched with the documented enums (`0x9245`/`0x9246`, `0x1F00`/`0x1F01`).
- **WebRTC filtering was incomplete.** Only `addEventListener` was wrapped, so `onicecandidate` and `instanceof` broke. The guarded constructor covers both paths and keeps the prototype chain intact.
- **Proxy settings were written unvalidated** and were not cleared when the feature was switched off. Configuration is validated first and reverted on disable.
- **`npm run check` failed on Windows.** The test harness recorded OS-native path separators, so the dependency assertion in `tests/service-worker.test.mjs` diverged on Windows while passing on the Linux CI runner. Recorded paths are now POSIX-normalised, so the suite is green on both platforms.

### Changed

- Decision logic moved into `src/core/` (trust, classifier, engine, identity) as pure, dependency-free modules loaded by both the service worker and the popup. String-split obfuscation and three duplicated domain lists were removed so the code can be audited.
- `src/content/injector.js` was replaced by `src/content/content-scan.js` (isolated world, web storage only), injected on demand rather than declared for every frame.
- Manifest permissions reduced to `cookies`, `declarativeNetRequest`, `proxy`, `scripting`, `storage`, `webNavigation`. `activeTab` and `sidePanel` were dropped; `minimum_chrome_version` is `116`.
- The popup reports why automatic cleanup is paused on a site, and locked items are never pre-selected for deletion.

### Added

- `npm test` (73 tests across unit, integration and static checks), `npm run validate`, `npm run syntax` and `npm run check`.
- `scripts/lib/validation.mjs`: manifest, locale, i18n usage, DOM contract, syntax, dangerous-API, secret-scan and single-source-of-truth checks.
- GitHub Actions workflow running syntax, validation, tests and packaging on Node 20 and 22.
- `SECURITY.md` with the threat model and reporting process.

## [6.0.0] - 2026-11-13

Initial public upload: Manifest V3 privacy extension with identity fragmentation, trust tiers, tracker blocking and cookie cleanup.

[Unreleased]: https://github.com/AilurMela/Onion-Shield/compare/v6.1.0...HEAD
[6.1.0]: https://github.com/AilurMela/Onion-Shield/releases/tag/v6.1.0
[6.0.0]: https://github.com/AilurMela/Onion-Shield/commit/5e8322e4405269501f4cb124188c0635260f2155
