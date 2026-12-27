# Security policy

## Supported versions

| Version | Supported |
| --- | --- |
| 6.1.x | yes |
| 6.0.x | no |

## Reporting a vulnerability

Open a private security advisory on this repository (Security -> Advisories -> Report a vulnerability). Please do not file a public issue for anything that could be exploited before a fix ships.

Include the affected version, the browser build, reproduction steps and the impact you believe it has. If the issue involves a specific host, a redacted example is enough.

## Threat model

### In scope

- **A page reading a device fingerprint.** Covered by the MAIN-world shield for hardware concurrency, device memory, WebGL vendor/renderer, canvas read-back and audio analysers.
- **A page discovering the local network address** through WebRTC ICE candidates. Private ranges (including CGNAT `100.64.0.0/10`) are filtered.
- **Third-party analytics and ad hosts** collecting requests or `Referer` headers. Blocked with third-party-scoped rules.
- **Tracking residue** in cookies and web storage. Classified, surfaced, and removed only when the confidence is high and the page holds no session.
- **Leakage through the extension itself.** The extension performs no network I/O by default and stores no browsing history.

### Out of scope

- Server-side fingerprinting that does not rely on the patched APIs (for example TLS or HTTP-header fingerprints).
- Malicious extensions or a compromised browser profile.
- Physical access to the device.
- Sites that break for reasons unrelated to this extension; the rollback path only restores items it removed.

## Design rules enforced by the build

1. Automatic deletion is opt-in by score, tier and lock state; anything uncertain is presented for review instead.
2. A session, a bank or a government domain is never modified unattended.
3. Cookie restoration preserves domain, path, `HttpOnly`, `SameSite`, expiry and store.
4. Trust is matched on registrable-domain boundaries, never by substring.
5. No credentials, personal identifiers or absolute user paths may appear in the repository; `scripts/lib/validation.mjs` fails the build if they do.
6. The extension contains no `eval`, no `new Function`, no `document.write` and no `innerHTML` assignment.
