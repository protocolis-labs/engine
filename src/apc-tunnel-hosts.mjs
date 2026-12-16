// Hosts the tunnel refuses: ad, ad-exchange, ad-verification, tracking and
// pop-up networks (2026-09-25). Every browser APC drives — the Chrome lane and
// the Firefox account lane — reaches the web through its own loopback tunnel
// (public-stealth-interaction.mjs: startTunnelProxy), which sees each
// connection's host. A page heavy with advertising opened over a hundred
// tunnels at once (measured on a how-to site: 101–124), and every one cost a
// host lookup; pages settled late, and their ads stood in front of what an
// agent reads. Refusing a known ad host at the tunnel is what a filtering DNS
// or an ad blocker does for many people: the browser sees that request fail,
// the page is never modified, no traffic is inspected, and the browser's own
// TLS stack still talks to every site it reaches.
//
// What is never refused, whatever a list says: the site APC was sent to (the
// owner allows each navigation's host), bot-protection, challenge and CAPTCHA
// providers (refusing them would fail the page's check of the visitor — the
// stealth substrate is harden-only), sign-in and identity providers, payment
// providers, consent managers (a site may hold its content until its consent
// tool loads) and shared infrastructure (fonts, maps, script CDNs). The most
// specific rule wins: ads.example.com can be refused under a protected
// example.com, and a protected host is never refused by a broader entry.
//
// Site-neutral: these are services that serve many sites, never a site's own
// content. APC_TUNNEL_BLOCK=off turns refusal off; APC_TUNNEL_BLOCKLIST_FILES
// (paths joined by ':') adds host lists (one host a line, hosts-file lines, or
// "||host^" rules); protected hosts stay protected.

import { readFileSync } from 'node:fs';
import path from 'node:path';

const BLOCKED = `
doubleclick.net googlesyndication.com googleadservices.com googletagservices.com adservice.google.com
imasdk.googleapis.com 2mdn.net google-analytics.com analytics.google.com
amazon-adsystem.com adnxs.com adsrvr.org rubiconproject.com pubmatic.com openx.net casalemedia.com
indexexchange.com criteo.com criteo.net taboola.com outbrain.com outbrainimg.com media.net yieldmo.com
sharethrough.com triplelift.com 3lift.com contextweb.com smartadserver.com adform.net bidswitch.net
lijit.com sovrn.com gumgum.com teads.tv spotxchange.com spotx.tv springserve.com smaato.net zedo.com
yieldlab.net adition.com advertising.com adtechus.com serving-sys.com flashtalking.com innovid.com
moatads.com doubleverify.com adsafeprotected.com scorecardresearch.com quantserve.com imrworldwide.com
ads.yahoo.com analytics.yahoo.com ads-twitter.com analytics.twitter.com ads.linkedin.com snap.licdn.com
ct.pinterest.com analytics.tiktok.com tr.snapchat.com sc-static.net bat.bing.com
mc.yandex.ru an.yandex.ru hm.baidu.com omtrdc.net demdex.net everesttech.net 2o7.net
bluekai.com addthis.com krxd.net exelator.com crwdcntrl.net rlcdn.com agkn.com tapad.com mathtag.com
turn.com eyeota.net adroll.com chartbeat.com chartbeat.net cxense.com
hotjar.com hotjar.io mouseflow.com fullstory.com clarity.ms crazyegg.com luckyorange.com luckyorange.net
inspectlet.com heapanalytics.com mixpanel.com cdn.segment.com api.segment.io api.amplitude.com cdn.amplitude.com
nr-data.net js-agent.newrelic.com
propellerads.com popads.net popcash.net adsterra.com exoclick.com juicyads.com trafficjunky.net
hilltopads.net clickadu.com mgid.com revcontent.com zergnet.com adcash.com onclickads.net cdn.onesignal.com
`.trim().split(/\s+/u);

const PROTECTED = `
cloudflare.com hcaptcha.com recaptcha.net google.com gstatic.com googleapis.com arkoselabs.com funcaptcha.com
datadome.co captcha-delivery.com perimeterx.net perimeterx.com px-cdn.net px-cloud.net pxchk.net humansecurity.com
akamaihd.net akamaized.net incapsula.com imperva.com geetest.com friendlycaptcha.com mtcaptcha.com awswaf.com
perfdrive.com fpjs.io fpcdn.io fingerprint.com sift.com forter.com riskified.com signifyd.com online-metrix.net
iesnare.com seon.io
apple.com icloud.com microsoft.com microsoftonline.com live.com okta.com oktacdn.com auth0.com onelogin.com
duosecurity.com login.gov id.me facebook.com github.com gitlab.com x.com twitter.com linkedin.com
stripe.com stripe.network paypal.com paypalobjects.com braintreegateway.com braintree-api.com adyen.com
checkout.com klarna.com klarnaservices.com affirm.com afterpay.com squareup.com authorize.net shopify.com
cookielaw.org onetrust.com cookiebot.com consensu.org trustarc.com didomi.io privacy-mgmt.com sp-prod.net
usercentrics.eu consentmanager.net iubenda.com termly.io osano.com
jsdelivr.net unpkg.com cdnjs.cloudflare.com bootstrapcdn.com jquery.com fonts.net typekit.net
`.trim().split(/\s+/u);

const hostOf = value => `${value ?? ''}`.trim().toLowerCase().replace(/^\*\./u, '').replace(/\.$/u, '');
const HOST = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/u;

// One host per line; hosts-file lines ("0.0.0.0 host"); "||host^" rules with
// no path or options. Anything else (a path, a pattern, an exception) is not
// a host rule and is left out.
export function parseHostList(text) {
  const hosts = new Set();
  for (const raw of `${text ?? ''}`.split(/\r?\n/u)) {
    if (/#(?:#|@#|\?#|\$#|%#)/u.test(raw)) continue;
    const line = raw.replace(/(?:^|\s)#.*$/u, '').trim();
    if (!line || line.startsWith('!') || line.startsWith('[') || line.startsWith('@@')) continue;
    let host = null;
    const rule = /^\|\|([^/^$*|]+)\^(?:\$third-party)?$/u.exec(line);
    if (rule) host = rule[1];
    else if (/^(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+\S+$/u.test(line)) host = line.split(/\s+/u)[1];
    else if (!/[\s/^$*|]/u.test(line)) host = line;
    host = hostOf(host);
    if (host && HOST.test(host) && host !== 'localhost') hosts.add(host);
  }
  return hosts;
}

// An address's origin (scheme, host, port), or null.
const originOf = value => {
  try {
    const url = new URL(`${value ?? ''}`);
    return /^https?:$/u.test(url.protocol) ? url.origin : null;
  } catch { return null; }
};

// The policy: blocked(host) and allow(host) (the owner's navigation targets),
// with how many connections each host had refused (bounded).
//
// A site that answers a refused ad host with a wall of its own ("ad blocker
// detected") is shown as it is to everyone else only when its page loads
// them (2026-09-27): `relax(origin)` lets ad hosts through while the page the
// browser shows is on that origin — never for any other page, and never for
// the refusal as a whole. `pageOrigin` (the owner's) says which origin the
// page is on when a connection asks; `refusedOn(origin)` counts what was
// refused while it was (bounded).
export function createHostPolicy({ enabled = process.env.APC_TUNNEL_BLOCK !== 'off',
  files = `${process.env.APC_TUNNEL_BLOCKLIST_FILES ?? ''}`.split(path.delimiter).filter(Boolean), extra = [],
  pageOrigin = null } = {}) {
  const blocked = new Set(BLOCKED);
  // Hosts another list names (a file, an extra entry): they refuse what they
  // name, never a protected host — a challenge's, a sign-in's, a payment's.
  const imported = new Set();
  for (const host of extra) imported.add(hostOf(host));
  for (const file of files) {
    try { for (const host of parseHostList(readFileSync(file, 'utf8'))) imported.add(host); } catch { /* an unreadable list adds nothing */ }
  }
  const protectedHosts = new Set(PROTECTED);
  const allowed = new Set();
  const refused = new Map();
  const relaxedOrigins = new Set();
  const refusedByOrigin = new Map();
  let pageOriginOf = typeof pageOrigin === 'function' ? pageOrigin : () => null;
  // The origin the page is on.
  const actualOrigin = () => {
    try { return originOf(pageOriginOf()); } catch { return null; }
  };
  // A navigation begun to another origin: until the page has moved (bounded,
  // 15 s), a connection is let through only when both the page's origin and
  // the one it is going to are relaxed — the navigation only tightens; one
  // that never lands (a download, an error) relaxes nothing.
  let expected = null;
  const expectedOrigin = () => {
    if (expected === null) return null;
    const now = actualOrigin();
    if (now !== expected.from || Date.now() > expected.until) { expected = null; return null; }
    return expected.origin;
  };
  const currentOrigin = actualOrigin;
  // The most specific entry that names the host (or a domain above it): its
  // number of labels, else 0.
  const depthIn = (set, host) => {
    const labels = host.split('.');
    for (let index = 0; index < labels.length - 1; index += 1) {
      if (set.has(labels.slice(index).join('.'))) return labels.length - index;
    }
    return 0;
  };
  // A host the lists refuse ('refuse'), one they would refuse but for the
  // page's relaxed origin ('relaxed'), or one they let through ('pass').
  const judge = value => {
    if (!enabled) return 'pass';
    const host = hostOf(value);
    if (!HOST.test(host)) return 'pass';
    const block = depthIn(blocked, host);
    if (block === 0 && depthIn(imported, host) === 0) return 'pass';
    if (depthIn(allowed, host) > 0) return 'pass';
    // Protected: only this list's own more specific entry refuses (an
    // advertising host under a shared domain), never another list's.
    const guard = depthIn(protectedHosts, host);
    if (guard > 0 && block <= guard) return 'pass';
    // The page is on an origin whose wall this refusal raised: let it load
    // what it asks for, as it would without APC (and, mid-navigation, only
    // when where it goes is relaxed too).
    const origin = currentOrigin();
    const going = expectedOrigin();
    return origin !== null && relaxedOrigins.has(origin) && (going === null || relaxedOrigins.has(going)) ? 'relaxed' : 'refuse';
  };
  return Object.freeze({
    enabled,
    blocked(value) {
      if (judge(value) !== 'refuse') return false;
      const host = hostOf(value);
      // Counted for the page that asked: mid-navigation, the one being loaded
      // (its requests can reach the tunnel before the browser's word that the
      // page is there reaches the owner).
      const origin = expectedOrigin() ?? currentOrigin();
      if (refused.size < 2_000 || refused.has(host)) refused.set(host, (refused.get(host) ?? 0) + 1);
      if (origin !== null && (refusedByOrigin.size < 2_000 || refusedByOrigin.has(origin))) {
        refusedByOrigin.set(origin, (refusedByOrigin.get(origin) ?? 0) + 1);
      }
      return true;
    },
    // Ad hosts let through while the page is on this origin (bounded: 200
    // origins a session). Refusal stays on for every other page.
    relax(value) {
      const origin = originOf(value);
      if (origin !== null && relaxedOrigins.size < 200) relaxedOrigins.add(origin);
      return origin !== null && relaxedOrigins.has(origin);
    },
    relaxed: value => relaxedOrigins.has(originOf(value)),
    // The allowance taken back (the reload failed, or the wall stayed).
    revoke(value) {
      const origin = originOf(value);
      if (origin !== null) relaxedOrigins.delete(origin);
    },
    // The relaxed origin a connection to this host is let through for, else
    // null: the tunnel keeps such connections only while the page stays there.
    relaxedFor: value => (judge(value) === 'relaxed' ? currentOrigin() : null),
    // Where connections let through must belong: mid-navigation, where the
    // page is going (so what was let through for the page it leaves ends).
    pageOrigin: () => expectedOrigin() ?? currentOrigin(),
    refusedOn: value => refusedByOrigin.get(originOf(value)) ?? 0,
    // Which origin the page is on, as the owner knows it (set once its
    // browser exists).
    watchPage(fn) {
      if (typeof fn === 'function') pageOriginOf = fn;
    },
    // A navigation to this origin has begun (see expectedOrigin).
    expect(value) {
      const origin = originOf(value);
      expected = origin === null ? null : { origin, from: actualOrigin(), until: Date.now() + 15_000 };
    },
    // A site APC is sent to is never refused, nor anything under it (under
    // example.com for www.example.com): its own assets are its content.
    allow(value) {
      const host = hostOf(value).replace(/^www\./u, '');
      if (HOST.test(host) && allowed.size < 5_000) allowed.add(host);
    },
    refusedHosts: () => [...refused].sort((a, b) => b[1] - a[1]).map(([host, count]) => ({ host, count })),
    size: () => blocked.size + imported.size,
  });
}
