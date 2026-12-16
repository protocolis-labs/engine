import { siteLockReadChecked } from './apc-broker-read-guard.mjs';
// One entry-lock authority decision for every vault release. The optional test
// hook observes successful decisions; it never changes their policy result.
import { getDomain } from 'tldts';

// Lock metadata retains legacy HTTP's own scheme. Existing release surfaces
// still enforce their secure-destination rules independently.
export function brokerLockSite(value) {
  if (typeof value !== 'string' || !value) return null;
  const explicit = /^[a-z][a-z0-9+.-]*:\/\//iu.test(value);
  const host = /^(?:localhost|(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?|127(?:\.[0-9]{1,3}){3}|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?(?:[/?#].*)?$/iu.test(value);
  if (!explicit && !host) return null;
  try {
    const url = new URL(explicit ? value : `https://${value}`);
    if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || !url.hostname) return null;
    return `${url.protocol}//${getDomain(url.hostname, { allowPrivateDomains: true }) ?? url.hostname}`;
  } catch { return null; }
}

// Saved metadata may be scheme-less; positive release evidence never is.
function observedOrigin(value, endpoint) {
  if (typeof value !== 'string' || !/^https?:\/\//iu.test(value)) return null;
  try {
    const url = new URL(value);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || !url.hostname) return null;
    return endpoint || url.origin === value ? url.origin : null;
  } catch { return null; }
}

// An endpoint is a non-browser request with exactly one actual recipient URL.
// Browser releases require positive page, top, frame and submission evidence.
export function siteLockDecision(entry, destination) {
  if (entry?.siteLocked !== true) { siteLockReadChecked(entry); return { allowed: true }; }
  const site = brokerLockSite(entry.origin);
  const approved = entry.siteLockSite ?? site;
  // 0.10.14 item 6: a lock held only because its record could not be read says so in a closed reason.
  const refuse = () => { throw Object.assign(new Error('This credential is locked to its saved site.'), { code: 'broker_site_locked',
    ...(entry.siteLockRecordUnreadable === true ? { reason: 'lock_record_unreadable' } : {}) }); };
  if (!site || site !== approved) refuse();
  let recipients;
  if (destination?.kind === 'endpoint') recipients = [destination.url];
  else if (destination?.kind === 'passkey') recipients = [destination.relyingPartyOrigin,
    destination.pageOrigin, destination.topOrigin, destination.frameOrigin];
  else {
    if (!Array.isArray(destination?.forms) || (destination.forms.length === 0 && destination.formless !== true)) refuse();
    recipients = [destination.pageOrigin, destination.topOrigin, destination.frameOrigin,
      ...destination.forms.map(form => form?.origin)];
  }
  if (recipients.some(value => {
    const origin = observedOrigin(value, destination?.kind === 'endpoint');
    return origin === null || brokerLockSite(origin) !== site;
  })) refuse();
  siteLockReadChecked(entry);
  return { allowed: true };
}

// Adapt the owner's pinned review evidence without inventing unknown facts.
export function siteLockPageDestination(pageOrigin, target) {
  return { pageOrigin, topOrigin: target?.topOrigin, frameOrigin: target?.origin,
    forms: target?.forms, formless: target?.formless };
}
