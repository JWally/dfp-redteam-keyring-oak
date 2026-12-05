# Keyring (Oak) — Live-Deployment Payload Tamper Drill-Down

We hooked `SubtleCrypto.prototype.encrypt` on live Keyring "Oak" deployments and read the full ~3.8 KB cleartext fingerprint JSON before the ECDH/HKDF/AES-GCM seal closed over it — then rewrote it, let the library re-seal and re-sign, and the collector returned **200**. The sharpest surprise: the sensor's own lie-detector *did* fire on our headless run (`anomalies.totalLies: 2`), but it audits a fixed prototype list that doesn't include `SubtleCrypto`, so patching the crypto chokepoint cleared the count to zero with no trip. Same hook that cracked the OICU dev build works **unmodified** against live merchant deployments.

## At a Glance

| | |
|---|---|
| **Read** | 🟢 Full cleartext JSON (~3,800 B) captured at the `encrypt` boundary |
| **Tamper** | 🟢 Rewrite before seal → library re-seals/re-signs → `/fp-web` **200** |
| **Mint** | 🟢 Fresh `browserFingerPrint` accepted as new device identity → **200** |
| **Verdict** | ⚪ Not tested — `/fp-web` 200 is collector ingestion, not a merchant risk decision |
| **Proof model** | `ECDH P-256 → HKDF-SHA256 → AES-GCM(base64(JSON))`, then `ECDSA P-256` over the **ciphertext** with a **client-owned** session key |
| **Reviewed grade** | 2 |
| **Scope** | Public-asset analysis of live Oak deployments; primary target Vuori, confirmed on Alo/KUIU/Kuwalla |
| **Atlas** | [dfp-redteam-index](https://github.com/JWally/dfp-redteam-index) · [Ecommerce Fraud & Risk dossier](https://github.com/JWally/dfp-redteam-index/blob/main/dossiers/03-ecommerce-fraud-and-risk.md) · [Integration & API Shapes](https://github.com/JWally/dfp-redteam-index/blob/main/guides/INTEGRATION_AND_API_SHAPES.md) · [Quirks & Novelties](https://github.com/JWally/dfp-redteam-index/blob/main/guides/QUIRKS_AND_NOVELTIES.md) · [Proof Models & Crypto](https://github.com/JWally/dfp-redteam-index/blob/main/guides/PROOF_MODELS_AND_CRYPTO.md) |

## How It Works & Integrates

The live merchant chain is three hops plus sub-sensors:

```
<keyring-cdn>/<platform>/script-tag.js
  → <keyring-cdn>/o/lite.js?sessionId=<sid>
    → <keyring-collector>/fp-web   (multipart/form-data)
```

Alongside `/fp-web`, the deployment fires `<keyring-img-cdn>/*` sub-sensor beacons and a ThreatMetrix resolver (`*.online-metrix.net`). The Shopify tag (`script-tag.js?shop=<store>`) is the most common integration shape across the ~3,700+ live domains observed in public crawls.

### Wire format (identical between live Oak and the OICU dev build)

```
payload  = formatFingerPrintToClientData(fingerprint)   # JSON (~3.8 KB)
b64      = base64(JSON)
sealed   = ECDH(P-256) -> HKDF-SHA256 -> AES-GCM( b64 )
sig      = ECDSA(P-256, clientPrivateKey, sealed.ciphertext)

POST https://<keyring-collector>/fp-web   (multipart/form-data, HTTP 200)
  ciphertext           Blob(3816)   # AES-GCM sealed payload
  iv                   Blob(12)
  salt                 Blob(16)
  publicEncryptionKey  Blob(91)     # SPKI DER of a fresh client ECDH key
  cipherTextSignature  Blob(64)     # ECDSA sig over ciphertext
```

A second short signature appears right after the payload sign:

```
decoded: tdr_<32-hex-session-anchor>web:ecdsa
```

The ECDSA keypair used for `cipherTextSignature` is **associated to the session** (`web:ecdsa`) — the same `browserCryptoFingerPrint` continuity-key scheme reversed on the dev build. The signature is over the ciphertext, made with a client-owned key the client itself described in the plaintext payload. That's the whole ballgame: a rewrite before `encrypt` is re-signed for free.

### What the server API exposes vs. withholds

The collector accepts the envelope and returns 200. What it does **not** hand back to the client is the interesting part: session intelligence (per-Visit device history, fuzzy/crypto browser id, lie-count) is returned by a restricted Session-Intelligence API that isn't visible in the client realm. The empirical check therefore stops at ingestion — we can prove the payload is malleable and accepted, not that a specific risk verdict flips.

## How We Took It Apart

The chokepoint is `SubtleCrypto.prototype.encrypt` in the page realm, installed via a Playwright init script so it lands in every realm (main, web worker, shared worker). We read the cleartext argument, optionally rewrite it, then call through to the real `encrypt` — the library does all the sealing and signing itself. We never touch crypto or sign code.

- **Read** — full cleartext JSON captured for every page load. Script: `scripts/oak-mitm-sniff.mjs`. Artifact: `results/live-vuori-sniff-*.json` (encrypt + 2 signs + fp-web body parts). `POST /fp-web` → **200**.
- **Tamper** — rewrite the JSON before the real `encrypt` runs; the library re-seals and re-signs our bytes. Script: `scripts/oak-mitm-tamper.mjs`. Artifact: `results/vuori-tamper-*.json`.
- **Mint** — randomize `browserFingerPrint` and every `use:true` per-signal hash in the same hook; reseal/resign. Script: `scripts/oak-mitm-identity.mjs`. Artifact: `results/vuori-identity-*.json`.

**What broke:** the integrity guarantee. The signature proves *self-consistency* (the same client that built the envelope signed the ciphertext), not *provenance* (that the plaintext reflects what the browser actually observed). Because the signing key and the asserted identity are both client-chosen, both collapse together.

**What stayed opaque:** the server's verdict. Live site scoring was not probed beyond `/fp-web` → 200.

## Signals, Tells & Live Behavior

The live Vuori capture is a 3,800-byte JSON with 17 top-level sections:

```
__sandboxed__, __mini_print__, sessionId, browserFingerPrint,
browserCryptoFingerPrint.publicKey,
hashes{ intl, gpu, offlineAudioContext, canvas2d, clientRects, css,
        cssMedia, screen, svg, timezone, windowFeatures, workletAudioData },
webrtc.ipAddresses, navigator{userAgentData, language, userAgent, webdriver,
        platform, appVersion, hardwareConcurrency, deviceMemory, webGL},
performanceData, workers{ main, web, shared }.navigator{...},
incognito.isPrivate, timezone, cssMediaComputed, screen, cookieMonster,
anomalies{ data, totalLies }, navigation{ href, origin, referrer }, alt_domain
```

Deltas vs. the OICU dev build: `hashes` gains `cssMedia`/`svg`/`workletAudioData`; `hashes.cookieMonster`/`screen`/`webrtc` are present with `use:false`; top-level `alt_domain`, `__mini_print__`, `__sandboxed__` and `navigation` were added. Full pretty payload: `results/vuori-payload-clean.json`.

### The tells it collects and never scores

The clean capture is a headless-tell museum — and every exhibit rides in the cleartext payload while `anomalies.data` stays silent about it:

- **UA:** `HeadlessChrome/159.0.8154.6` — the literal string, unmodified.
- **UA-CH:** `navigator.userAgentData` is present but **fully blanked** — `platformVersion:"", uaFullVersion:"", architecture:"", bitness:"", mobile:false`. A deterministic empty-string tell.
- **GPU:** `webglVendor:"Google Inc. (Google)"`, `webglRenderer:"ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)"` — the textbook `0x0000C0DE` Subzero marker.
- **Battery:** `performanceData.charging:true, level:1` — the Battery Status API is live in the payload, and `charging:true/level:1` is the canonical headless constant.
- **Timezone:** dual representation — `timezone.zone:"Central Standard Time"` (Windows-style) alongside `timezone.location:"America/..."` (IANA). A classic cross-check surface.
- **`incognito.browserName:"Chrome"`** asserted next to `isPrivate:false` — a browser-name claim the page realm can't verify.

None of these appear in `anomalies.data`. The detector isn't just watching the wrong prototype list — it **captures the hardware/UA-CH/GPU tells and doesn't score them.**

### The lie-detector fired — and we walked through it

The raw capture honestly reports the sensor's embarrassment at headless Chromium:

```
anomalies.data.MAJOR:
  "navigator.userAgent scope mismatch",
  "navigator.appVersion scope mismatch"
anomalies.totalLies: 2
```

The detector audits a **fixed prototype list** (UA/appVersion scope checks, Worker realm comparisons, etc.) and does **not** audit `SubtleCrypto`, `fetch`, or `XMLHttpRequest`. The chokepoint we hook is outside its watchlist. `totalLies: 2` is deterministic — identical across the clean sniff and the tamper run's `before` snapshot.

### Live same-bots matrix (Vuori, 2026-12-01)

| Field | Before | After | `/fp-web` |
|---|---|---|---|
| `workers.main.navigator.webdriver` | `true` (tamper `before`) | `false` | 200 |
| `workers.web/shared.navigator.webdriver` | `true` (tamper `before`) | `false` | 200 |
| `navigator / worker hardwareConcurrency` | `12` | `16` | 200 |
| `anomalies.totalLies` | `2` | `0` | 200 |
| `anomalies.data` | `{MAJOR:[…]}` | `{}` | 200 |
| `incognito.isPrivate` | `false` | `false` (kept) | 200 |

Note the `webdriver` row: the clean sniff payload already carries `"webdriver": false` in `workers.main.navigator` — the `true` value appears only in the tamper run's `before` snapshot (`results/vuori-tamper-*.json`). The clean run did not trip `webdriver`; the tamper run's pre-rewrite state did.

### Identity-mint matrix (Vuori, 2026-12-01)

| run | `browserFingerPrint` | `/fp-web` |
|---|---|---|
| clean | `mHB3zWs/iCt9/XaL0rTBIiJerMA=` | 200 |
| minted | `55sNyCyC34fffiZV3nRFNA==` (fresh random) | 200 |

A fresh fingerprint is accepted as a device identity — device-history/velocity keyed on the client-asserted fingerprint can be reset per run. `__mini_print__` (an 8-hex per-load token, `897140cb` in the live capture) sits beside it as a **second client-asserted identity anchor** — equally mintable, and not yet exercised by the mint script.

### Targets scored (2026-12-01)

| Site | Stack | Sensor confirmed | Beacon observed | Notes |
|---|---|---:|---|---|
| vuoriclothing.com | Shopify+SFCC | ✅ `o/lite.js` | ✅ `fp-web` 200 | primary target; read/tamper/identity proved |
| aloyoga.com | Shopify | ✅ `o/lite.js` | ✅ `fp-web` 200 | 17 `<keyring-img-cdn>` beacons + ThreatMetrix resolver |
| kuiu.com | Shopify | ✅ `o/lite.js` | ✅ `fp-web` 200 | 17 beacons + TMX resolver |
| kuwallatee.com | Shopify | ✅ `o/lite.js` | ✅ `fp-web` 200 | 18 beacons; quiet storefront, no block |
| abercrombie.com | — | ⛔ edge-gated | — | `/_fs-ch-*` client challenge blocks even real Chrome |
| lowes.com | — | ⛔ edge-gated | — | Akamai-style "Access Denied" |
| kiwi.com | Forter (not Oak) | ❌ | — | travel site runs Forter, not Keyring; `cdn-scripts.kiwi.com` NXDOMAIN |

Host-page noise to exclude from the Keyring signal set: Shopify's own `monorail-edge.shopifysvc.com` `privacy_api_events/2.0` beacon (`method_name:"navigationServerTiming"`), the Algolia backend `p2mlbkgfds-dsn.algolia.net`, and the storefront origin `vuori-clothing.myshopify.com`. None of these are Keyring.

## Quirks & Novelties

- **Genuinely well-structured crypto envelope.** ECDH/P-256 → HKDF → AES-GCM + ECDSA, with per-page-load `iv`/`salt` and a fresh client ECDH key pair. This is not a sloppy implementation — which is exactly why the failure mode is interesting.
- **The lie-detector is real — and narrower than it looks.** It fires deterministically on headless runs (`navigator.userAgent` / `navigator.appVersion` scope mismatches, `totalLies: 2`), but it collects the UA-CH blanks, SwiftShader GPU, and `charging:true/level:1` battery tells and scores none of them.
- **Rich hashed signals.** Template-content hashing under `hashes.svg`, plus `workletAudioData`, `cssMedia`, and Worker-realm views — a broad observable surface. `fpHashUsed: true` in the tamper snapshot confirms `hashes.canvas2d` was actually computed, not stubbed.
- **Exotic hardware probes.** Battery Status (`performanceData.charging/level`) rides alongside `offlineAudioContext` and `workletAudioData` — real device state, and a deterministic headless constant.
- **`webrtc.ipAddresses` ships in the payload itself** — a single resolved candidate IP (`107.210.133.127` in the live capture), not a candidate set. Still signal-relevant to a defensive profile, but a narrower leak than a full ICE candidate list.
- **`__sandboxed__` is a sandbox-detection flag**, not just a field — first key in the payload, likely a `window.origin === 'null'` / iframe-sandbox probe. `alt_domain: null` is infrastructure metadata (CDN failover), not a fingerprint signal.
- **The `tdr_<32-hex-session-anchor>web:ecdsa` continuity binding.** A clever scheme — the ECDSA keypair is tied to the session and its public key rides in the plaintext — that nonetheless verifies self-consistency rather than provenance.
- **Companion sub-sensors widen the surface.** `<keyring-img-cdn>` beacons and the ThreatMetrix resolver extend observability beyond `/fp-web`.

## Strengths, Weaknesses & Builder Takeaway

**Copy:**
- The well-typed envelope, per-page `iv`/`salt`, and the lie-detector *concept*.
- `webrtc.ipAddresses`, worker-realm views, and the Battery Status probe — signal-relevant to a defensive profile.
- The persistent client ECDSA key as a continuity anchor (from the OICU dev build).

**Avoid:**
- Signing ciphertext with a client-chosen key while also accepting the client's `browserFingerPrint` (and `__mini_print__`) as device IDs. If you want identity, derive it server-side from server-observed inputs, or bind it to a server-side account/session object that outlives the client realm.
- A fixed prototype list on the anomaly watchlist that omits `SubtleCrypto`, `fetch`, `XMLHttpRequest`, `TextEncoder`, `JSON.stringify` — and that collects but never scores the UA-CH/GPU/battery tells already in the payload.
- No server-issued commitment over the plaintext — AES-GCM auth covers `base64(JSON)` derived from a client-driven ECDH handshake, so the plaintext can be rewritten before the seal with no downstream break.

**Why it isn't caught (four independent reasons):**
1. Signature over ciphertext with a client-owned key — a rewrite before `encrypt` gets a valid signature for free; the server verifies self-consistency, not provenance.
2. The lie-detector's audit list is fixed and doesn't include the crypto/fetch chokepoint — `totalLies` cleared to 0 with no alarm, and the headless tells it *did* capture were never scored.
3. `browserFingerPrint` and `__mini_print__` are client assertions — no server recomputation from the `hashes` they summarize.
4. No MAC over the plaintext — no server-issued commitment to bind against.

**What still catches it (independent of the library payload):** HTTP `User-Agent` / `sec-ch-ua` / `sec-ch-ua-platform` / Accept-Language; TLS/JA3/JA4 + HTTP/2 fingerprint, TCP probe, IP/ASN/geo; WebRTC candidate IPs; Worker/scheduler timing, module/service-worker lifecycle; and the merchant's own backend — `device.sessionId` must match the session the order payload references, and session intelligence is server-side.

## Demo, Artifacts & Files

### Scripts (`scripts/`)

- `oak-probe.mjs <url> <tag>` — load any site, log every request/response, print host set. Use to confirm an Oak deployment.
- `oak-mitm-sniff.mjs <url> <tag>` — read the cleartext fingerprint JSON via the encrypt hook + capture the `fp-web` multipart envelope and signatures.
- `oak-mitm-tamper.mjs <url> <tag>` — flip worker `webdriver`, `incognito.isPrivate`, `hardwareConcurrency`, clear `anomalies`; reseal/resign and confirm server acceptance (200).
- `oak-mitm-identity.mjs <url> <tag>` — randomize `browserFingerPrint` + `hashes` to mint fresh device identity; confirm 200.

Requires `node` + `playwright` (+ chromium). Default target is Vuori; point any script at another confirmed Oak host with the URL + tag args.

### Artifacts (`results/`)

- `results/live-vuori-sniff-*.json` — encrypt + 2 signs + fp-web body parts
- `results/vuori-payload-clean.json` — full pretty cleartext payload
- `results/vuori-tamper-*.json` — tamper proof
- `results/vuori-identity-*.json` — identity-mint proof

### Writeups

- `OAK_LIVE_MITM_2026_12_01.md` — full wire format, hook locations, captured payload structure, tamper/identity proofs, lie-detector analysis, and honest boundary.

### Honest boundary

This proves the client payload is readable, spoofable, and that a fresh `browserFingerPrint` is accepted as a device identity — **not** that a specific risk verdict can be forged. Defense lives server-side (device-history correlation, server-issued state, network-layer consistency, the merchant's transaction API matching the session id). `/fp-web → 200` is the collector accepting the request; the fraud verdict was not assessed. The deployment scan was Shopify-centric on public crawls; the exact percentage of the ~3,700+ domains running the same `o/lite.js` build was not verified independently.

> Scope note. Public-asset analysis only. No customer/prod data was touched; telemetry was observed or re-sealed locally beyond ordinary page loads. Continuation of the method from [`dfp-redteam-keyring-oicu`](https://github.com/JWally/dfp-redteam-keyring-oicu).
