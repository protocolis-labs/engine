// The unlocked local owner's search. These comparisons carry no release authority.
import { loginSite } from './login-site-address.mjs';

export const LOGIN_SITE_DATA = 'apc.viewer.login-sites.v1';
export const SITE_LIMIT = 20;
export const officialField = name => name === 'URL' || /^KP2A_URL(?:_\d+)?$/u.test(name);
export const proposalField = name => /^APC Agent URL(?: \d+)?$/u.test(name);

export function canonicalOrigin(text) {
  if (typeof text !== 'string' || text.length > 1024) return null;
  try {
    const url = new URL(text);
    return ['https:', 'http:'].includes(url.protocol) && !url.username && !url.password ? url.origin : null;
  } catch { return null; }
}

export function canPromote(origin) {
  const site = loginSite(origin);
  return origin.startsWith('https://') && origin === site?.origin && Boolean(site.domain)
    && !site.host.endsWith('.localhost');
}

function storedData(entry) {
  try { return JSON.parse(entry.customData?.get(LOGIN_SITE_DATA)?.value ?? '{}'); } catch { return null; }
}

// Only the pre-promotion history snapshot carries this marker.
export function historyPromotion(entry) {
  return storedData(entry)?.promotion ?? null;
}

export function readSiteData(entry) {
  const record = storedData(entry);
  const uses = (Array.isArray(record?.uses) ? record.uses : []).filter(row =>
    row && canonicalOrigin(row.origin) === row.origin && typeof row.origin === 'string'
    && Number.isSafeInteger(row.days) && row.days > 0 && /^\d{4}-\d{2}-\d{2}$/u.test(row.lastDay));
  const dismissed = (Array.isArray(record?.dismissed) ? record.dismissed : []).filter(origin =>
    typeof origin === 'string' && canonicalOrigin(origin) === origin);
  return { uses: uses.slice(-SITE_LIMIT), dismissed: dismissed.slice(-SITE_LIMIT), lastAction: record?.lastAction ?? null };
}

export function writeSiteData(entry, record) {
  (entry.customData ??= new Map()).set(LOGIN_SITE_DATA, { value: JSON.stringify(record), lastModified: new Date() });
}

export function recordDay(record, origin, day) {
  if (record.dismissed.includes(origin)) return false;
  const previous = record.uses.find(row => row.origin === origin);
  if (previous && previous.lastDay >= day) return false;
  record.uses = [...record.uses.filter(row => row !== previous), { origin, days: (previous?.days ?? 0) + 1, lastDay: day }].slice(-SITE_LIMIT);
  return true;
}
