# Keyring / Oak — live-deployment payload tamper drill-down

Authorized red-team on **public-asset analysis of live Keyring "Oak" device
profiling deployments** (the `script-tag.js` → `o/lite.js` → `dp.keyring.example/fp-web`
sensor chain). Telemetry observed locally and re-sealed client-side; **no
customer/prod data touched, no orders, no logins, no vendor-server abuse beyond
normal page loads.** Continuation of the method from
[`dfp-redteam-keyring-oicu`](../dfp-redteam-keyring-oicu): the same
`SubtleCrypto.encrypt` hook that cracked the dev build works **unmodified**
against live Oak deployments.

## What we proved (live)

1. **Read the payload** — the full cleartext fingerprint JSON is recoverable at
   the `SubtleCrypto.prototype.encrypt` boundary, before Oak ECDH/HKDF/AES-GCM
   seals it. Captured live on Spandex (`results/live-spandex-sniff-*.json`).
2. **Tamper with the payload, re-sealed & accepted** — rewrite the JSON before
   `encrypt`, let the library re-seal and re-sign: `webdriver→false`,
   `hardwareConcurrency→16`, `anomalies.totalLies→0`. `POST /fp-web` → **200**.
3. **Mint fresh device identity** — randomize `browserFingerPrint` + per-signal
   hashes, reseal/resign: new fingerprint **accepted** (`/fp-web` → 200).
   Client-asserted identity, same class of finding as OICU §4.
4. **The lie-detector is bypassed by the hook point.** Spandex's live sensor
   flagged our headless run (`anomalies.totalLies: 2`, scope mismatches) — but
   it inspects a fixed prototype list that does **not** include
   `SubtleCrypto`/`fetch`, so a patch at the crypto chokepoint is invisible
   (`totalLies` cleared to 0, server accepted).

## Scripts (`scripts/`)

- `oak-probe.mjs <url> <tag>` — load any site, log every request/response,
  print host set. Use to confirm an Oak deployment.
- `oak-mitm-sniff.mjs <url> <tag>` — read the cleartext fingerprint JSON via
  the encrypt hook + capture the `fp-web` multipart envelope and signatures.
- `oak-mitm-tamper.mjs <url> <tag>` — flip worker `webdriver`,
  `incognito.isPrivate`, `hardwareConcurrency`, clear `anomalies`; reseal/resign
  and confirm server acceptance (200).
- `oak-mitm-identity.mjs <url> <tag>` — randomize `browserFingerPrint` + `hashes`
  to mint fresh device identity; confirm 200.

## Report

- `OAK_LIVE_MITM_2026_12_01.md` — full wire format, hook locations, captured
  payload structure, tamper/identity proofs, lie-detector analysis, and honest
  boundary.

## Targets scored (2026-12-01)

| Site | Stack | Sensor confirmed | Beacon observed | Notes |
|---|---|---:|---|---|
| spandex.example | Shopify+SFCC | ✅ `o/lite.js` | ✅ `fp-web` 200 | primary target; read/tamper/identity proved |
| woo-yoga.example | Shopify | ✅ `o/lite.js` | ✅ `fp-web` 200 | 17 `imgs.keyring` beacons + ThreatMetrix resolver |
| target-c.example | Shopify | ✅ `o/lite.js` | ✅ `fp-web` 200 | 17 beacons + TMX resolver |
| target-d.example | Shopify | ✅ `o/lite.js` | ✅ `fp-web` 200 | 18 beacons; quiet storefront, no block |
| target-e.example | — | ⛔ edge-gated | — | `/_fs-ch-*` client challenge blocks even real Chrome |
| target-f.example | — | ⛔ edge-gated | — | Akamai-style "Access Denied" |
| target-g.example | Forter (not Oak) | ❌ | — | travel site runs Forter, not Keyring; `cdn-scripts.target-g.example` NXDOMAIN |

## Honest boundary

Same as OICU: this proves the client payload is readable, spoofable, and that a
fresh `browserFingerPrint` is accepted as a device identity — **not** that a
specific risk verdict can be forged. Defense lives server-side (device-history
correlation, server-issued state, network-layer consistency, the merchant's
transaction API matching the session id).

Requires `node` + `playwright` (+ chromium). Default target is Spandex; point any
script at another confirmed Oak host with the URL + tag args.

> Scope note. Public-asset analysis only. No customer/prod data was touched;
> telemetry was observed or re-sealed locally beyond ordinary page loads.