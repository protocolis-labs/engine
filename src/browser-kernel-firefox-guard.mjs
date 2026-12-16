// APC's browser-side tracker guard. The extension serializes this same matcher;
// no filter-list data or third-party blocking implementation is involved.
import { createHash, randomUUID } from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function trackerGuardChallengeDocument(url) {
  try {
    return /\/(?:captcha|challenge|interstitial)[^/]*(?:\/|$)|\/blocked(?:\/|$)/iu.test(new URL(url).pathname);
  } catch { return false; }
}

export function trackerGuardSensorShape(url) {
  try {
    return /^\/px\/PX[A-Za-z0-9]{6,10}\/(?:init\.js$|main\.min\.js$|xhr\/)/u.test(new URL(url).pathname);
  } catch { return false; }
}

// PerimeterX's third-party bridge hosts: never cancelled (a page whose sensor
// runs anyway must not see its telemetry die mid-flight), but a page's contact
// with them is the evidence that teaches the bare-token rule below. Self-
// contained: the serialized background carries this function's source alone.
export function trackerGuardSensorHost(host) {
  const clean = `${host ?? ''}`.toLowerCase().replace(/\.$/u, '');
  return ['px-cloud.net', 'px-client.net', 'px-cdn.net', 'perimeterx.net', 'pxchk.net']
    .some(domain => clean === domain || clean.endsWith(`.${domain}`));
}

// The first-party sensor shape some sites host under a bare generated token
// (measured: priceline's /9aTjSd0n/init.js, its collector under /9aTjSd0n/xhr/):
// the token is exactly eight base62 characters, the entry files are init.js or
// main.min.js, and the collector lives under xhr/. Not a path prefix: ordinary
// first segments (products, download, catalog) never match.
export function trackerGuardLearnedShape(url) {
  try {
    const { pathname } = new URL(url);
    const entry = /^\/([A-Za-z0-9]{8})\/(?:init\.js|main\.min\.js)(?:[?#]|$)/u.exec(pathname);
    if (entry) return { token: entry[1], xhr: false };
    const xhr = /^\/([A-Za-z0-9]{8})\/xhr\//u.exec(pathname);
    return xhr ? { token: xhr[1], xhr: true } : null;
  } catch { return null; }
}

// A generated token mixes case without a word's shape (measured: 9aTjSd0n,
// aOtQIWNf, PXK3bezZfO); a site's own directory name is uniformly lowercase or
// a plain capitalized word ("products", "Products"). Site-neutral by
// construction.
export function trackerGuardRandomToken(token) {
  return typeof token === 'string' && /[A-Z]/u.test(token) && /[a-z]/u.test(token)
    && !/^[A-Z][a-z]*$/u.test(token);
}

// The registrable domain for the first-party check: the last two labels, plus
// the last three under a known multi-part public suffix (news.co.uk and
// shop.co.uk are NOT one party). The suffix list is the small set of common
// second-level suffixes, inlined so the serialized background carries it; an
// unknown suffix falls back to two labels — wider as a party than reality, the
// pre-fix behaviour, with the challenge carve-outs still first in every path.
export function trackerGuardRegistrable(host) {
  const labels = `${host ?? ''}`.toLowerCase().replace(/\.$/u, '').split('.');
  const last = labels[labels.length - 1] ?? '';
  const second = labels[labels.length - 2] ?? '';
  if (labels.length > 2 && ((last === 'uk' && ['co', 'org', 'me', 'ac', 'gov', 'net', 'ltd', 'plc'].includes(second))
    || (['au', 'jp', 'nz', 'za', 'kr', 'tw', 'hk', 'sg', 'my', 'th', 'ph', 'id', 'vn', 'in', 'cn', 'br', 'mx', 'ar', 'il', 'tr'].includes(last)
      && ['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne'].includes(second)))) {
    return labels.slice(-3).join('.');
  }
  return labels.slice(-2).join('.');
}

// A sensor ENTRY in either form — the third-party entry-script shape, the
// /px/PX…/ entry files, or a first-party bare-token ENTRY (never the xhr
// collector: a cancelled collector must not arm the blackout while the entry
// code still runs). Serialized into the background by toString().
export function trackerGuardSensorEntryShaped(url, type) {
  try {
    const parsed = new URL(url);
    if ((type === 'script' || type === 'sub_frame')
      && /^\/(?:init\.js|main\.min\.js|index\.js|PX[A-Za-z0-9]{6,10}\/(?:init\.js|main\.min\.js))(?:[?#]|$)/u.test(parsed.pathname)) return true;
    if (/^\/px\/PX[A-Za-z0-9]{6,10}\/(?:init\.js|main\.min\.js)$/u.test(parsed.pathname)) return true;
    const learned = trackerGuardLearnedShape(parsed.href);
    return learned !== null && !learned.xhr;
  } catch { return false; }
}

export function trackerGuardDecision(url, { type, documentUrl, challengeOpen = false, challengeDocument = false,
  sensorKilled = false, evidence = null } = {}) {
  if (type === 'main_frame') return 'pass';
  let parsed;
  try { parsed = new URL(url); } catch { return 'pass'; }
  const host = parsed.hostname.toLowerCase().replace(/\.$/u, '');
  const challengePath = /\/(?:captcha|challenge|interstitial)[^/]*(?:\/|$)/iu;
  if (host.split('.')[0].startsWith('captcha') || challengePath.test(parsed.pathname)) {
    return 'exempt-challenge';
  }
  // A frame that is itself a challenge document is a challenge asset, whatever its path.
  if (type === 'sub_frame' && trackerGuardChallengeDocument(url)) return 'exempt-challenge';
  // Challenge assets still activate tab mode when loaded by a challenge document.
  // challengeDocument: this request's own document is an ordinary-URL frame the
  // background knows to sit in a challenge context (a widget under /blocked).
  if (challengeDocument || trackerGuardChallengeDocument(documentUrl)) return 'pass';
  if (challengeOpen) return 'pass';
  if (trackerGuardSensorHost(host)) {
    // The vendor's pre-entry beacons cancel blind (measured on wayfair:
    // ift…/ns and b…/api/v1/PX…/d/p fire BEFORE the sensor script requests,
    // so a page-state blackout cannot catch them on the first visit). Pure
    // telemetry hosts — no site content, no challenge assets (those live on
    // captcha.* hosts and pass above regardless) — and never the sensor's
    // primary channels, so a running sensor on an unrecognised page keeps
    // its collectors.
    if (host === 'ift.px-cloud.net' || host === 'b.px-cdn.net') return 'cancel';
    // The vendor's third-party sensor ENTRY SCRIPTS cancel — the code itself,
    // the same thing the old add-on did (measured: wayfair's
    // ri.px-cloud.net/index.js, fiverr's client.px-cdn.net/PX…/main.min.js).
    if ((type === 'script' || type === 'sub_frame') && /^\/(?:init\.js|main\.min\.js|index\.js|PX[A-Za-z0-9]{6,10}\/(?:init\.js|main\.min\.js))(?:[?#]|$)/u.test(parsed.pathname)) {
      return 'cancel';
    }
    // And when THIS page's sensor entry was already cancelled, its telemetry
    // cancels too — the old add-on's total blackout (measured on wayfair: with
    // the entry dead, the surviving XHR beacons alone still flag the visitor;
    // uBO contacts no vendor host there at all). Safe exactly because the
    // entry is dead: the only PX code left is an inline stub, whose reports
    // failing is the blackout uBO ships — never a half-open exchange, which
    // needs a running sensor (the 5 Oct and round-3 lesson).
    if (sensorKilled) return 'cancel';
    return 'pass';
  }
  if (trackerGuardSensorShape(url)) return 'cancel';
  // The bare-token shape cancels only on the page's own registrable domain. A
  // generated token (mixed case without a word's shape) cancels at once, from
  // the very first request (measured: evidence-gated learning is too late for
  // a fresh identity — the sensor's first run is what flags it). Entry files
  // cancel once that origin has shown PerimeterX evidence in this session; the
  // xhr collector only for its own learned token — a collector fires solely
  // after its entry loaded, so the token was in play, and the per-origin token
  // bound stays meaningful. Without a document, or off-domain, nothing cancels.
  const learned = trackerGuardLearnedShape(parsed.href);
  if (learned && documentUrl) {
    let documentHost = null;
    try { documentHost = new URL(documentUrl).hostname; } catch { /* no document host */ }
    if (documentHost !== null
      && trackerGuardRegistrable(host) === trackerGuardRegistrable(documentHost)) {
      if (!learned.xhr && trackerGuardRandomToken(learned.token)) return 'cancel';
      if (evidence?.tokenLearned === true) return 'cancel';
      if (!learned.xhr && evidence?.originPxEvidence === true) return 'cancel';
    }
  }
  return 'pass';
}

export function trackerGuardCancels(url) {
  return trackerGuardDecision(url) === 'cancel';
}

const files = {
  'manifest.json': `${JSON.stringify({
    manifest_version: 2,
    name: 'APC Firefox Tracker Guard',
    version: '1.1.0',
    permissions: ['webRequest', 'webRequestBlocking', '<all_urls>'],
    background: { scripts: ['background.js'] },
    browser_specific_settings: { gecko: { id: 'firefox-tracker-guard@apc.local' } },
  }, null, 2)}\n`,
  'background.js': `${trackerGuardDecision.toString()}\n${trackerGuardChallengeDocument.toString()}\n${trackerGuardSensorShape.toString()}\n${trackerGuardSensorHost.toString()}\n${trackerGuardLearnedShape.toString()}\n${trackerGuardRandomToken.toString()}\n${trackerGuardRegistrable.toString()}\n${trackerGuardSensorEntryShaped.toString()}\n
const challengeTabs = new Set();
const maxChallengeTabs = 1024;
// Never evict a challenge tab and resume cancelling its requests. On overflow,
// pass all requests until this background is restarted; memory stays bounded.
let challengeOverflow = false;
// Documents whose sensor entry was cancelled (that document's vendor telemetry
// cancels for the rest of its lifetime — the old add-on's total blackout), and
// documents known to sit in a challenge context (ordinary-URL widget frames
// under a challenge page). Both per tab, keyed by document URL, both bounded
// (1024 tabs, 64 documents each), both failing open.
const blackoutTabs = new Map();
const challengeDocs = new Map();
const maxGuardTabs = 1024;
const maxGuardDocuments = 64;
const boundedDocumentAdd = (map, tabId, key) => {
  if (!Number.isInteger(tabId) || tabId < 0) return;
  let documents = map.get(tabId);
  if (documents === undefined) {
    if (map.size >= maxGuardTabs) return;
    documents = new Set();
    map.set(tabId, documents);
  }
  if (documents.size < maxGuardDocuments) documents.add(key);
};
// What this session learned, never persisted: which origins showed PerimeterX
// evidence (the key), and which bare tokens to cancel on them (the set). The
// candidate table holds entry tokens that passed while no evidence existed;
// evidence promotes them. Bounded; overflow fails open (requests pass).
const maxOrigins = 256;
const maxTokens = 64;
const pxEvidence = new Map();
const candidates = new Map();
const originSlot = (map, origin) => {
  if (!map.has(origin)) {
    if (map.size >= maxOrigins) map.delete(map.keys().next().value);
    map.set(origin, new Set());
  }
  return map.get(origin);
};
const noteCandidate = (origin, token) => {
  const set = originSlot(candidates, origin);
  if (set.size < maxTokens) set.add(token.toLowerCase());
};
const noteEvidence = (origin, token = null) => {
  const learned = originSlot(pxEvidence, origin);
  for (const candidate of candidates.get(origin) ?? []) if (learned.size < maxTokens) learned.add(candidate);
  if (token !== null && learned.size < maxTokens) learned.add(token);
};
const originOfDetails = details => {
  try { return trackerGuardRegistrable(new URL(details.documentUrl).hostname); } catch { return null; }
};
const evidenceFor = details => {
  const origin = originOfDetails(details);
  if (origin === null) return {};
  const shape = trackerGuardLearnedShape(details.url);
  return { originPxEvidence: pxEvidence.has(origin),
    tokenLearned: shape !== null && pxEvidence.get(origin)?.has(shape.token.toLowerCase()) === true };
};
// The vendor carries the app id in the path (PX<id>…) and, for collectors, in
// the hostname (collector-px<id>.px-cloud.net — measured on chegg, lowercased).
// Tokens are opaque ids: stored and compared in lowercase.
const pxTokenOf = url => {
  try {
    const u = new URL(url);
    const collector = /^collector-px([a-z0-9]{6,10})\.px-cloud\.net$/u.exec(u.hostname);
    if (collector !== null) return collector[1].length === 8 ? collector[1] : null;
    const found = /PX([A-Za-z0-9]{6,10})(?=[/?#]|$)/u.exec(u.pathname + u.search);
    return found !== null && found[1].length === 8 ? found[1].toLowerCase() : null;
  } catch { return null; }
};
// tabs.onRemoved requires no tabs permission (no sensitive tab fields read).
// Optional: without it, the next main-frame request still clears the tab, and
// a missing API must never stop the request listener below from registering.
if (browser.tabs?.onRemoved) browser.tabs.onRemoved.addListener(tabId => { challengeTabs.delete(tabId); blackoutTabs.delete(tabId); });
browser.webRequest.onBeforeRequest.addListener(
  details => {
    try {
      const tabId = details.tabId;
      const hasTab = Number.isInteger(tabId) && tabId >= 0;
      const docKey = typeof details.documentUrl === 'string' ? details.documentUrl : '';
      // A fresh frame document never inherits the previous one's blackout: a
      // frame navigation to a URL clears that URL's key at once. The TOP
      // document's state is cleared only when its navigation COMPLETES (the
      // onCompleted listener below) — a failed navigation must never strip
      // protection from the surviving document.
      if (hasTab && details.type === 'sub_frame') blackoutTabs.get(tabId)?.delete(details.url);
      const challengeDocument = hasTab && challengeDocs.get(tabId)?.has(docKey) === true;
      const decision = trackerGuardDecision(details.url, {
        ...details, challengeOpen: challengeOverflow || (hasTab && challengeTabs.has(tabId)),
        challengeDocument,
        sensorKilled: hasTab && (blackoutTabs.get(tabId)?.has(docKey) ?? false),
        evidence: evidenceFor(details),
      });
      // Only an EXECUTING entry script arms the blackout — never a frame
      // navigation (its document is the embedder's), never a non-executing
      // request to an entry-shaped URL (an image or beacon establishes no
      // entry death), and never a collector.
      if (hasTab && decision === 'cancel' && details.type === 'script'
        && trackerGuardSensorEntryShaped(details.url, details.type)) {
        boundedDocumentAdd(blackoutTabs, tabId, docKey);
      }
      // A challenge page's ordinary-URL child frames are challenge context
      // too, however deep: their own requests pass like the page's do.
      if (hasTab && details.type === 'sub_frame' && decision === 'pass'
        && (challengeDocument || trackerGuardChallengeDocument(docKey))) {
        boundedDocumentAdd(challengeDocs, tabId, details.url);
      }
      const origin = originOfDetails(details);
      if (origin !== null) {
        try {
          const host = new URL(details.url).hostname;
          if (trackerGuardSensorHost(host)) noteEvidence(origin, pxTokenOf(details.url));
          else if (decision === 'pass') {
            const shape = trackerGuardLearnedShape(details.url);
            if (shape !== null && !shape.xhr
              && trackerGuardRegistrable(host) === origin) noteCandidate(origin, shape.token);
          }
        } catch { /* not a URL: nothing to learn */ }
      }
      if (hasTab && decision === 'exempt-challenge' && !challengeTabs.has(tabId)) {
        if (challengeTabs.size < maxChallengeTabs) challengeTabs.add(tabId);
        else challengeOverflow = true;
      }
      return decision === 'cancel' ? { cancel: true } : {};
    } catch { /* the listener itself fails open */ return {}; }
  },
  { urls: ['<all_urls>'] },
  ['blocking'],
);
// The top document's tab state (challenge latch, blackouts, challenge
// documents) clears when its navigation COMPLETES; a failed navigation leaves
// the surviving document's protection intact. Optional: a missing API must
// never stop the request listener above from registering.
if (browser.webRequest.onCompleted) browser.webRequest.onCompleted.addListener(
  details => {
    if (details.type !== 'main_frame') return;
    const tabId = details.tabId;
    if (Number.isInteger(tabId) && tabId >= 0) {
      challengeTabs.delete(tabId);
      blackoutTabs.delete(tabId);
      challengeDocs.delete(tabId);
    }
  },
  { urls: ['<all_urls>'] },
);
`,
};

const digest = createHash('sha256').update(Object.values(files).join('')).digest('hex');

function privateDirectory(directory) {
  try { mkdirSync(directory, { mode: 0o700 }); } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  const stat = lstatSync(directory);
  if (stat.isSymbolicLink() || !stat.isDirectory()
    || (typeof process.getuid === 'function' && stat.uid !== process.getuid())) {
    throw new Error(`Unsafe Firefox tracker guard directory: ${directory}`);
  }
  chmodSync(directory, 0o700);
}

// Regenerable install data, shared by this user's lanes, never part of a saved
// device or profile. Check both directory boundaries before reading any files.
// Same-UID directory replacement between checks is outside the threat model: that user can already change the browser profile.
export function trackerGuardDirectory() {
  const user = typeof process.getuid === 'function' ? `-${process.getuid()}` : '';
  const root = path.join(os.tmpdir(), `apc-firefox-guard${user}`);
  privateDirectory(root);
  const directory = path.join(root, digest);
  privateDirectory(directory);
  for (const [name, bytes] of Object.entries(files)) {
    const target = path.join(directory, name);
    try {
      const stat = lstatSync(target);
      if (stat.isFile() && readFileSync(target).equals(Buffer.from(bytes))) continue;
    } catch { /* Missing or unreadable payload entries must be replaced. */ }
    rmSync(target, { recursive: true, force: true });
    const temporary = path.join(directory, `.${name}-${randomUUID()}.tmp`);
    try {
      writeFileSync(temporary, bytes, { flag: 'wx', mode: 0o600 });
      renameSync(temporary, target);
    } finally {
      try {
        unlinkSync(temporary);
      } catch (error) {
        if (error.code !== 'ENOENT') throw error;
      }
    }
  }
  return directory;
}
