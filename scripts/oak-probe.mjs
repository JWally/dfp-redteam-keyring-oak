#!/usr/bin/env node
/**
 * probe.mjs <url> <tag> — load a target in real Chromium, log every
 * request/response (URL + method + resourceType + status + size) to
 * /tmp/opencode/oak/<tag>-requests.json, print a host set and any
 * signifier-like matches (keyring, o/lite, loader, fp-web, etc).
 */
import { chromium } from 'playwright';
import { writeFileSync, mkdirSync } from 'node:fs';

const target = process.argv[2];
const tag = process.argv[3] || 'probe';
if (!target) { console.error('usage: probe.mjs <url> <tag>'); process.exit(1); }
const interesting = /keyring\.com|o\/lite|loader\.js|script-tag|fp-web|\/o\/|\/profile|\/device|/i;
const sink = { target, reqs: [], resp: [] };

const browser = await chromium.launch({ headless: true, args: ['--no-sandbox'] });
const ctx = await browser.newContext({
  userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  locale: 'en-US',
  viewport: { width: 1440, height: 900 },
});
const page = await ctx.newPage();
page.on('request', r => { sink.reqs.push({ u: r.url(), t: r.resourceType(), m: r.method() }); });
page.on('response', async r => {
  sink.resp.push({ u: r.url(), s: r.status() });
  if (interesting.test(r.url())) {
    let len = '?'; try { len = (await r.body()).byteLength; } catch (e) {}
    console.log('RESP', r.status(), len, r.url().slice(0, 240));
  }
});
try {
  await page.goto(target, { waitUntil: 'domcontentloaded', timeout: 60000 });
} catch (e) { console.log('goto error:', e.message.slice(0, 300)); }
await page.waitForTimeout(12000);
const title = await page.title().catch(() => '?');
console.log('PAGE title=', title, 'url=', page.url());
const hostSet = [...new Set(sink.reqs.map(r => { try { return new URL(r.u).host; } catch(e){ return r.u; } }))].sort();
console.log('HOSTS TOUCHED (' + hostSet.length + '):\n' + hostSet.join('\n'));
mkdirSync('/tmp/opencode/oak', { recursive: true });
writeFileSync(`/tmp/opencode/oak/${tag}-requests.json`, JSON.stringify(sink, null, 2));
await browser.close();
