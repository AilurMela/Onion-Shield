# Cookie-Assassin (Onion Shield)

A local-only, Manifest V3 browser extension that fragments the browser fingerprint, blocks third-party trackers, and removes tracking residue without ever breaking a signed-in session.

No servers, no telemetry, no accounts. Everything is computed and stored on the user's own machine.

## What it does

| Area | Behaviour |
| --- | --- |
| Identity fragmentation | Each install gets a 16-byte seed. The seed deterministically selects one internally consistent hardware profile, so a single identity can never present an impossible machine (for example 64 GB of RAM behind a 2012 GPU). |
| Fingerprint surfaces | `hardwareConcurrency`, `deviceMemory`, WebGL vendor/renderer, canvas read-back, Web Audio analysers and WebRTC ICE candidates are covered in the page's own world, before any page script runs. |
| Tracker blocking | `declarativeNetRequest` blocks third-party analytics/ads hosts and strips their `Referer` header. First-party visits to those same hosts keep working. |
| Classification | Cookies and web-storage keys are graded into behavioural assets, privacy residue and performance junk. |
| Cleanup | Only high-confidence tracking residue is removed automatically, and only on pages that hold no session and are not high-trust. Everything else requires an explicit click. |
| Rollback | If a page visibly breaks after a cleanup, the exact cookies (domain, path, `HttpOnly`, `SameSite`, expiry) and storage keys that were removed are recreated in place and whitelisted. |

## Trust tiers

| Tier | Meaning | Cleanup | Spoofing |
| --- | --- | --- | --- |
| `high-trust` | Registrable domain is a bank, payment provider or government domain | Paused | Off (real values) |
| `frozen` | The site holds a session cookie | Paused | Off (real values) |
| `fragmented` | No session, not high-trust | Allowed for high-confidence residue | On |

Trust is matched on registrable-domain boundaries (`host === domain` or `host.endsWith('.' + domain)`), never by substring. `evilbank.example` therefore cannot inherit the trust of a bank.

## Privacy boundaries

- The extension makes **no network request** by default. The optional public-IP check used for identity rotation is off unless the user enables it, is throttled to one request per five minutes, and only ever sends a request to the configured echo endpoint.
- Browsing history is not stored. Only per-host whitelists and three aggregate counters exist.
- Cookies are read through `chrome.cookies` scoped to a single URL; page storage is read in an isolated world. The two paths never merge.
- The build fails if any source file contains an email address, phone number, private key, cloud access key or absolute user path.

## Install (unpacked, developer mode)

1. Download or clone this repository.
2. Open `chrome://extensions` and enable **Developer mode**.
3. Choose **Load unpacked** and select the `cookie-assassin/` directory.
4. Reload any open tab.

Requires Chrome 116 or newer (Manifest V3, `world: "MAIN"` content scripts, `chrome.storage.session`).

## Architecture

```
cookie-assassin/
  manifest.json              MV3 manifest, least-privilege permission set
  _locales/{en,zh_CN}/        all user-facing strings
  src/core/                  pure, dependency-free decision modules (no chrome.*)
    trust.js                   registrable-domain trust tiers
    classifier.js              assets / privacy / junk scoring
    engine.js                  DNR rules, badge, cookie payloads, proxy validation
    identity.js                seed, hardware profile, IP-rotation planning
  src/background/
    service-worker.js          wiring: navigation, injection, audit, rollback
    proxy-controller.js        identity store and validated chrome.proxy writes
  src/content/
    inject-fp.js               MAIN-world fingerprint hardening
    content-scan.js            isolated-world web-storage scanner
  src/popup/                   the entire UI
```

The core modules are the single source of truth. The popup and the service worker both load them, so the two surfaces can never disagree about a tier or a score. Everything privileged (cookies, `chrome.proxy`, `scripting`) stays in the service worker.

## Scoring model

| Signal | Score | Auto-clean |
| --- | --- | --- |
| Asset keyword (`auth`, `cart`, `session`, ...) | 0 | never |
| JWT-shaped credential | 0 | never |
| JSON carrying application keys (`url`, `orderId`, `sku`, ...) | 0 | never |
| Sensitive location payload | 80 | yes |
| Tracking key pattern (`_ga`, `utm_`, `fbclid`, ...) | 70 | yes |
| Opaque high-entropy value | 45 | no (review only) |
| Stale / oversized / junk-marked entry | 40 | no |

Two thresholds are deliberate: `privacyFloor = 40` is what the UI shows for review, `autoCleanThreshold = 70` is what the background may delete unattended. Random-looking tokens sit at 45 precisely so a CSRF or session token is never deleted by a heuristic.

## Testing

```bash
npm test        # unit + integration tests (node:test)
npm run syntax  # parse every .js as a classic script and every .mjs as a module
npm run validate # manifest, locales, DOM contract, secrets, single-source checks
npm run check   # all three, in that order
```

No dependencies are required: Node.js 20 or newer and nothing else. The tests run the extension sources in `node:vm` sandboxes with mocked `chrome.*` APIs, exercise the classifier against assets/trackers/junk, drive the service worker's lifecycle events, and replay real DOM behaviour for the injected shield. `scripts/lib/validation.mjs` additionally asserts that no credential or personal path ever reaches the repository.

## References (MDN)

- [Content scripts](https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/Content_scripts) and the `world: "MAIN"` execution world
- [`declarativeNetRequest`](https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/declarativeNetRequest)
- [`cookies`](https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/cookies) and [`SameSite`](https://developer.mozilla.org/docs/Web/HTTP/Headers/Set-Cookie/SameSite)
- [`proxy`](https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/proxy)
- [`scripting.executeScript`](https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/API/scripting/executeScript)
- [Background service workers](https://developer.mozilla.org/docs/Mozilla/Add-ons/WebExtensions/Background_scripts)
- [`CanvasRenderingContext2D.getImageData`](https://developer.mozilla.org/docs/Web/API/CanvasRenderingContext2D/getImageData), [`HTMLCanvasElement.toDataURL`](https://developer.mozilla.org/docs/Web/API/HTMLCanvasElement/toDataURL)
- [`WebGLRenderingContext.getParameter`](https://developer.mozilla.org/docs/Web/API/WebGLRenderingContext/getParameter)
- [`RTCPeerConnection`](https://developer.mozilla.org/docs/Web/API/RTCPeerConnection)
- [`Storage`](https://developer.mozilla.org/docs/Web/API/Storage) and [`requestIdleCallback`](https://developer.mozilla.org/docs/Web/API/Window/requestIdleCallback)
- [`crypto.getRandomValues`](https://developer.mozilla.org/docs/Web/API/Crypto/getRandomValues)

## Changes in 6.1.0

This release is a security hardening pass over 6.0.0. See [CHANGELOG.md](CHANGELOG.md) for the itemised list and [SECURITY.md](SECURITY.md) for the threat model.

## Licence

MIT. See [LICENSE](LICENSE).
