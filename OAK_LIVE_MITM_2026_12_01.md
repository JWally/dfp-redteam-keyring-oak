# Keyring Oak — live-deployment payload tampering assessment

**Date:** 2026-12-01
**Target:** live Keyring "Oak" device-profiling deployments (primary:
`spandex.example`; confirmed: `woo-yoga.example`, `target-c.example`, `target-d.example`)
**Sensor chain:** `cdn-scripts.keyring.example/<platform>/script-tag.js` →
`cdn-scripts.keyring.example/o/lite.js?sessionId=<sid>` →
`dp.keyring.example/fp-web` (multipart), plus `imgs.keyring.example/*` sub-sensor
beacons and a ThreatMetrix resolver (`*.metrix.example`).
**Method:** carry-over from the OICU/dev-stack work — hook
`SubtleCrypto.prototype.encrypt` in the page realm to read/re-write the
*cleartext* payload before Oak seals it, then let the library reseal/resign.
**Question:** does the live site's Oak sensor expose its payload, accept a
tampered-but-valid re-seal, and accept a fresh client-minted device identity?
**Answer:** **Yes — all three, on the live merchant deployment.**

---

## 1. Wire format (live, identical to the OICU dev build)

```
payload  = formatFingerPrintToClientData(fingerprint)   # JSON (~3.8 KB)
b64      = base64(JSON)
sealed   = ECDH(P-256) -> HKDF-SHA256 -> AES-GCM( b64 )
sig      = ECDSA(P-256, clientPrivateKey, sealed.ciphertext)

POST https://dp.keyring.example/fp-web   (multipart/form-data, HTTP 200)
  ciphertext         Blob(3816)   # AES-GCM sealed payload
  iv                 Blob(12)
  salt               Blob(16)
  publicEncryptionKey Blob(91)    # SPKI DER of fresh client ECDH key
  cipherTextSignature Blob(64)    # ECDSA sig over ciphertext
```

A second short signature appears right after the payload sign:

```
decoded: tdr_<32-hex-session-anchor>web:ecdsa
```

i.e. the crypto key used for `cipherTextSignature` is an ECDSA keypair
**associated to the session** (`web:ecdsa`), the same `browserCryptoFingerPrint`
continuity-key scheme reversed on the dev build. The signature is over the
ciphertext, made with a client-owned key the client itself described in the
plaintext payload — so a rewrite before `encrypt` is re-signed for free.

## 2. Cleartext payload (live capture, Spandex)

Captured at the encrypt boundary: 3,800-byte JSON, 17 top-level sections.

```
sessionId, browserFingerPrint, browserCryptoFingerPrint.publicKey,
hashes{ intl, gpu, offlineAudioContext, canvas2d, clientRects, css,
        cssMedia, screen, svg, timezone, windowFeatures, workletAudioData },
webrtc.ipAddresses, navigator{userAgentData, language, userAgent, webdriver,
        platform, appVersion, hardwareConcurrency, deviceMemory, webGL},
performanceData, workers{ main, web, shared }.navigator{...},
incognito.isPrivate, timezone, cssMediaComputed, screen, cookieMonster,
anomalies{ data, totalLies }, navigation{ href, origin, referrer }
```

Deltas vs the OICU dev build: `hashes` gains `cssMedia`/`svg`/`workletAudioData`;
`hashes.cookieMonster`/`screen`/`webrtc` present with `use:false`; top-level
`alt_domain`, `__mini_print__`, `__sandboxed__` and `navigation` added. Full
pretty payload: `results/spandex-payload-clean.json`.

### The live sensor's own lie-detector fired — and we walked through it

The raw capture reports the sensor's embarrassment at headless Chromium:

```
anomalies.data.MAJOR:
  "navigator.userAgent scope mismatch",
  "navigator.appVersion scope mismatch"
anomalies.totalLies: 2
```

Same as the dev build, the detector audits a **fixed prototype list**
(UA/appVersion scope checks, Worker realm comparisons, etc.) and does **not**
audit `SubtleCrypto`, `fetch`, or `XMLHttpRequest`. So the chokepoint we hook is
outside its watchlist — the rewrite below clears `totalLies` to 0 with no trip.

## 3. Attack A — read the payload (live)

`SubtleCrypto.prototype.encrypt` hook → full cleartext JSON captured for every
page load. Script: `scripts/oak-mitm-sniff.mjs`.
Artifact: `results/live-spandex-sniff-*.json` (encrypt + 2 signs + fp-web body
parts). `POST /fp-web` → **200**.

## 4. Attack B — tamper and re-seal, accepted (live)

Same hook, but rewrite the JSON before the real `encrypt` runs; the library
re-seals and re-signs our bytes (we do not touch crypto/sign code):

| field | before | after |
|---|---|---|
| `workers.main.navigator.webdriver` | `true` | `false` |
| `workers.web/shared.navigator.webdriver` | `true` | `false` |
| `navigator / worker hardwareConcurrency` | `12` | `16` |
| `anomalies.totalLies` | `2` | `0` |
| `anomalies.data` | `{MAJOR:[…]}` | `{}` |
| `incognito.isPrivate` | `false` | `false` (kept) |

`POST /fp-web` → **200**. The library happily produced a valid AES-GCM seal +
ECDSA signature over the attacker-modified plaintext, and the server accepted
it. (Headless UA/appVersion scope mismatches show in the raw payload — honestly
logged — but are separate from the tamper: a coherent browser profile hides
those too.)

Script: `scripts/oak-mitm-tamper.mjs`. Artifact:
`results/spandex-tamper-*.json`.

## 5. Attack C — mint a fresh device identity (live)

Randomize `browserFingerPrint` and every `use:true` per-signal hash in the same
hook; reseal/resign; the fingerprint the server uses for identity is now
client-chosen. `POST /fp-web` → **200**.

Observed (live Spandex):

| run | `browserFingerPrint` |
|---|---|
| clean | `mHB3zWs/iCt9/XaL0rTBIiJerMA=` |
| minted | `55sNyCyC34fffiZV3nRFNA==` (fresh random) |

Just as on the dev build (OICU §4), a fresh fingerprint is accepted as a device
identity — device-history/velocity keyed on the client-asserted fingerprint can
be reset per run.

Script: `scripts/oak-mitm-identity.mjs`. Artifact:
`results/spandex-identity-*.json`.

## 6. Why it isn't caught

1. **Signature over ciphertext with a client-owned key.** The ECDSA key jumps
   through `browserCryptoFingerPrint.publicKey`, itself set client-side. A
   rewrite before `encrypt` gets a valid signature for free; server verifies
   self-consistency, not provenance.
2. **The lie-detector's audit list is fixed and doesn't include the crypto /
   fetch chokepoint.** `totalLies` cleared to 0 with no alarm; server accepted.
3. **`browserFingerPrint` is a client assertion.** No server recomputation from
   the `hashes` it summarizes — new fingerprint ⇒ new (accepted) identity.
4. **No MAC over the plaintext.** AES-GCM auth is on `base64(JSON)` but the
   key/IV derive from an ECDH handshake with a static server key and client
   salt; the *plaintext* has no server-issued commitment to bind against.

## 7. What still catches it (independent of the library payload)

Same layers as OICU §6, untouched by payload tamper:

- HTTP `User-Agent` / `sec-ch-ua` / `sec-ch-ua-platform` / Accept-Language
- TLS/JA3/JA4 + HTTP/2 fingerprint, TCP probe, IP/ASN/geo
- WebRTC candidate IPs (the payload itself ships `webrtc.ipAddresses`)
- Worker/scheduler timing, module/service-worker lifecycle
- The merchant's own backend: `device.sessionId` must match the session the
  order payload references, and **session intelligence is server-side**
  (per-Visit device history, fuzzy/crypto browser id, lie-count — returned by
  the restricted Session-Intelligence API, not the client).

## 8. Deployment notes across the scanned fleet

- **~3,700+ live domains** run Keyring per public crawls; Shopify tag
  (`script-tag.js?shop=<store>`) is the most common. All four sensors observed
  today loaded the **same** `o/lite.js` bundle modulo session query string.
- Every Oak sensor also fires **non-encrypted `imgs.keyring.example/<random>.js`
  sub-sensor beacons** with `w2txo5aa` (ThreatMetrix resolver-org prefix) and a
  big base64url query param, plus a **ThreatMetrix** resolver on
  `*.metrix.example` — i.e. Keyring's web profiling still leans on the
  LexisNexis device graph in parallel with its own encrypted payload.
- Target E (edge "client challenge"), Target F (edge "Access Denied") and
  Target H (403) are gated at the edge and unobservable with headless tooling;
  target-g.example is **Forter**, not Oak (`cdn-scripts.target-g.example` doesn't resolve), so
  the earlier first-party-proxy recollection does not map to this vendor on
  that property.

## 9. Repro

```bash
node scripts/oak-probe.mjs https://www.spandex.example/ spandex     # confirm chain
node scripts/oak-mitm-sniff.mjs   https://www.spandex.example/ spandex  # read plaintext
node scripts/oak-mitm-tamper.mjs  https://www.spandex.example/ spandex  # tamper + 200
node scripts/oak-mitm-identity.mjs https://www.spandex.example/ spandex # mint identity + 200
```

Requires `node` + `playwright` with Chromium (browsers present on the test box;
the scripts default `headless: true`).