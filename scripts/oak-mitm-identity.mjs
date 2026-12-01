#!/usr/bin/env node
/**
 * oak-mitm-identity.mjs — live Oak identity mint.
 *
 * On a live Oak deployment, randomize the client-computed `browserFingerPrint`
 * (the value the server derives fuzzy/stable identity from) plus the per-signal
 * hashes, then let the library reseal/resign. A 200 from dp.keyring.example/fp-web
 * means the server accepted a brand-new client-asserted device identity —
 * a "fresh device" per run.
 *
 * Usage: node oak-mitm-identity.mjs <url> <tag>
 */
import { chromium } from 'playwright';
import { mkdirSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';

const target = process.argv[2] || 'https://www.spandex.example/';
const tag = process.argv[3] || 'spandex';

const INIT = `(() => {
  const SC = window.SubtleCrypto && SubtleCrypto.prototype;
  const top = window.top;
  top.__oak = top.__oak || { events: [] };
  if (!SC || window.__oakHooked) return; window.__oakHooked = true;
  const realEncrypt = SC.encrypt;
  SC.encrypt = function (algo, key, data) {
    let out = data;
    try {
      if (algo && algo.name === 'AES-GCM' && data && typeof data.byteLength === 'number') {
        const bytes = new Uint8Array(data);
        let txt = ''; try { txt = new TextDecoder().decode(bytes); } catch (e) {}
        if (txt.trim().startsWith('{')) {
          const j = JSON.parse(txt);
          const beforeFp = j.browserFingerPrint;
          // mint a fresh random fingerprint + per-signal hashes
          const newHash = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))));
          j.browserFingerPrint = newHash();
          for (const k of Object.keys(j.hashes || {})) {
            if (j.hashes[k] && j.hashes[k].use) j.hashes[k].hash = newHash();
          }
          out = new TextEncoder().encode(JSON.stringify(j));
          top.__oak.events.push({ ts: Date.now(), beforeFp, afterFp: j.browserFingerPrint, fpChanged: beforeFp !== j.browserFingerPrint });
        }
      }
    } catch (e) { top.__oak.events.push({ ts: Date.now(), err: String(e) }); }
    return realEncrypt.call(this, algo, key, out);
  };
})();`;

const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
const ctx = await browser.newContext({
  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  locale: 'en-US', viewport: { width: 1440, height: 900 },
});
await ctx.addInitScript({ content: INIT });
const page = await ctx.newPage();
const resp = [];
page.on('response', r => { if (/dp\.keyring\.com/.test(r.url())) { resp.push({ s: r.status(), u: r.url() }); console.log('FP-WEB RESP', r.status()); } });
try { await page.goto(target, { waitUntil: 'domcontentloaded', timeout: 60000 }); } catch (e) { console.log('goto:', e.message.slice(0, 160)); }
await page.waitForTimeout(15000);
const events = await page.evaluate(() => window.__oak?.events || []).catch(() => []);
mkdirSync('/tmp/opencode/oak/results', { recursive: true });
const out = `/tmp/opencode/oak/results/${tag}-identity-${Date.now()}.json`;
writeFileSync(out, JSON.stringify({ target, resp, events }, null, 2));
console.log('identity events:', events.length);
for (const e of events) console.log(JSON.stringify(e));
console.log('fp-web responses:', JSON.stringify(resp));
console.log('wrote', out);
await browser.close();