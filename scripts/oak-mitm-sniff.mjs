#!/usr/bin/env node
/**
 * oak-mitm-sniff.mjs — live Oak payload read.
 *
 * Loads a live Keyring Oak deployment (Spandex/etc) in Chromium and hooks
 * SubtleCrypto.prototype.encrypt to capture the *cleartext* fingerprint JSON
 * before it is ECDH/HKDF/AES-GCM sealed to dp.keyring.example/fp-web. Also
 * captures the multipart fp-web body and any signifier beacon calls. No
 * modification — read-only.
 *
 * Usage: node oak-mitm-sniff.mjs <url> <tag>
 */
import { chromium } from 'playwright';
import { createServer } from 'node:http';
import { mkdirSync, writeFileSync } from 'node:fs';

const target = process.argv[2] || 'https://www.spandex.example/';
const tag = process.argv[3] || 'spandex';

const INIT = `(() => {
  const SC = window.SubtleCrypto && SubtleCrypto.prototype;
  const top = window.top;
  top.__oak = top.__oak || { encrypts: [], signs: [], fetches: [] };
  if (!SC || window.__oakHooked) return; window.__oakHooked = true;
  const realEncrypt = SC.encrypt, realSign = SC.sign;
  SC.encrypt = function (algo, key, data) {
    try {
      if (algo && algo.name === 'AES-GCM' && data && typeof data.byteLength === 'number') {
        const bytes = new Uint8Array(data);
        let txt = ''; try { txt = new TextDecoder().decode(bytes); } catch (e) {}
        top.__oak.encrypts.push({ ts: Date.now(), size: bytes.length, text: txt });
      }
    } catch (e) { top.__oak.encrypts.push({ err: String(e) }); }
    return realEncrypt.call(this, algo, key, data);
  };
  SC.sign = function (algo, key, data) {
    try {
      const bytes = new Uint8Array(data);
      top.__oak.signs.push({ ts: Date.now(), size: bytes.length, b64: btoa(String.fromCharCode(...bytes)) });
    } catch (e) {}
    return realSign.call(this, algo, key, data);
  };
  window.__oakBodies = [];
  const rf = window.fetch;
  window.fetch = function (input, init) {
    try {
      const u = typeof input === 'string' ? input : input && input.url;
      if (init && init.method === 'POST') {
        let body = null;
        if (init.body && typeof init.body.entries === 'function') {
          body = {};
          for (const [k, v] of init.body.entries()) body[k] = v instanceof Blob ? ('Blob(' + v.size + ')') : String(v);
        } else if (typeof init.body === 'string') body = init.body.slice(0, 300000);
        if (u && body) top.__oakBodies.push({ ts: Date.now(), url: u, body });
      }
    } catch (e) {}
    return rf.call(this, input, init);
  };
})();`;

const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
const ctx = await browser.newContext({
  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  locale: 'en-US', viewport: { width: 1440, height: 900 },
});
await ctx.addInitScript({ content: INIT });
const page = await ctx.newPage();
page.on('response', r => { if (/dp\.keyring\.com|fp-web/.test(r.url())) console.log('RESP', r.status(), r.url().slice(0, 120)); });
try { await page.goto(target, { waitUntil: 'domcontentloaded', timeout: 60000 }); } catch (e) { console.log('goto:', e.message.slice(0, 160)); }
await page.waitForTimeout(20000);
const cap = await page.evaluate(() => ({ ...window.__oak, bodies: window.__oakBodies })).catch(() => null);
const payloads = (cap?.encrypts || []).filter(e => e.text && /[{[]/.test(e.text));
console.log('encrypts', cap?.encrypts?.length, 'json-plaintext', payloads.length, 'signs', cap?.signs?.length, 'post-bodies', cap?.bodies?.length);
mkdirSync('/tmp/opencode/oak/results', { recursive: true });
const out = `/tmp/opencode/oak/results/${tag}-sniff-${Date.now()}.json`;
writeFileSync(out, JSON.stringify(cap, null, 2));
for (const e of payloads) {
  console.log('--- payload', e.size, 'bytes');
  try { const j = JSON.parse(e.text); console.log('keys:', Object.keys(j).join(', ')); console.log('sessionId:', j.sessionId, '| browserFingerPrint:', (j.browserFingerPrint || '').slice(0, 40)); }
  catch (err) { console.log('non-json text head:', (e.text || '').slice(0, 300)); }
}
console.log('wrote', out);
await browser.close();