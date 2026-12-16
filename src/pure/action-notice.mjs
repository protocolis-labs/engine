// Action feedback policy: plain facts in, plain receipt fields out. No DOM,
// timer, random source, origin or provider knowledge lives in these rules.
import { isRateNotice, rateNoticePatterns } from './widget-notice.mjs';

export const ACTION_NOTICE_RULES = Object.freeze({
  noticeWords: 60, noticeChars: 512, unchangedThreshold: 3,
  progressWords: ['loading', 'saving', 'please wait'],
  progressSuffixPattern: '(?:\\.{1,3}|\u2026)$',
  // Three or more small slide/position numbers are chatter. Two-number
  // counters, signed remaining counts and any words remain action feedback.
  positionChatterPattern: '^\\d{1,2}(?:[\\s,;|\u00b7\u2022/\u2013\u2014]+\\d{1,2}){2,}$',
  // K3e: player captions and elapsed/duration clocks are media content,
  // not the result of the current act. Container decisions use only DOM
  // relationships and semantic boundaries; no site vocabulary.
  mediaCounterPattern: '^\\d+:[0-5]\\d\\s*/\\s*\\d+:[0-5]\\d$',
  mediaElementsSelector: 'video, audio',
  mediaLiveSelector: '[role~="alert"], [role~="status"], [aria-live]:not([aria-live="off"])',
  mediaBoundarySelector: 'body, html, main, article, aside, form, dialog, [role~="main"], [role~="dialog"]',
  mediaContainerSelector: 'figure, section, [role~="group"], [role~="region"], [role~="application"]',
  mediaGroupLevels: 4,
  nonControlRoles: ['main', 'dialog', 'menu', 'menubar', 'region', 'navigation', 'complementary', 'article', 'body', 'html'],
  ratePatterns: rateNoticePatterns(),
  states: [['follow', 'unfollow', 'following'], ['save', 'saved', 'unsave'], ['subscribe', 'subscribed', 'unsubscribe'],
    ['like', 'liked', 'unlike'], ['join', 'joined', 'leave'], ['enable', 'enabled', 'disable', 'disabled']],
  baseMs: 1_000, factor: 2, jitter: 0.25, capMs: 60_000,
  // A request a handler issues starts after the input event finishes bubbling
  // (the browser dispatches fetch in a later task: a fraction of a millisecond;
  // a framework's effect, tens): a write begun this soon after the gesture is
  // still the act's own. Background pollers run on their own clock.
  attributionSlackMs: 250,
});

export function boundedNotice(text) {
  return `${text ?? ''}`.replace(/\s+/gu, ' ').trim().split(' ').slice(0, ACTION_NOTICE_RULES.noticeWords)
    .join(' ').slice(0, ACTION_NOTICE_RULES.noticeChars);
}

// Keep the rule portable: the document observer uses the same words and
// echo comparison as the host-side classifier, including detached notices.
export function actionNoticeText(notice, { requestedValue, controlLabel, visuallyHidden = false, role, inMediaPlayer = false } = {}, rules = ACTION_NOTICE_RULES) {
  const text = `${notice ?? ''}`.replace(/\s+/gu, ' ').trim();
  // A player's captions and clock are no act's feedback, whatever they say
  // ("Slow down" in a caption); a player's alert still is. Outside a player
  // the same words are feedback as before.
  if (inMediaPlayer && `${role ?? ''}`.split(/\s+/u).includes('alert') !== true) return '';
  // This function is serialized into the page observer, so consume the
  // canonical pattern table passed in its rules instead of a module closure.
  const rate = rules.ratePatterns.some(pattern => new RegExp(pattern, 'iu').test(text));
  const clean = value => `${value ?? ''}`.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase();
  if (visuallyHidden && role !== 'alert' && !rate) return '';
  const progress = value => rules.progressWords.includes(clean(value).replace(new RegExp(rules.progressSuffixPattern, 'u'), '').trim());
  const echo = value => [requestedValue, controlLabel].some(candidate => {
    const needle = clean(candidate), haystack = clean(value);
    // Preview/live regions sometimes repeat the same draft twice. Only a
    // whole repeated value is chatter; a saved/error suffix remains feedback.
    return needle && haystack && haystack.split(needle).every(part => !part.trim());
  });
  const parts = text.split(/\s+[\u00b7\u2022|]\s+/u);
  const kept = parts.filter(part => !progress(part) && !echo(part));
  const said = kept.length === parts.length ? text : kept.join(' \u00b7 ');
  return new RegExp(rules.positionChatterPattern, 'u').test(said) ? '' : said;
}

export function toggleFamily(snapshot) {
  if (!snapshot || snapshot.control === false || ACTION_NOTICE_RULES.nonControlRoles.includes(snapshot.role)) return null;
  const name = `${snapshot.label ?? ''}`.normalize('NFKC').toLowerCase().trim();
  const word = /^([\p{L}]+)/u.exec(name)?.[1];
  const states = ACTION_NOTICE_RULES.states.find(family => family.includes(word));
  if (states) return states[0];
  if (snapshot.pressed !== null && snapshot.pressed !== undefined || ['checkbox', 'switch'].includes(snapshot.role)
    || snapshot.checked !== null && snapshot.checked !== undefined) return `${snapshot.role || 'toggle'}:${name}`.slice(0, 160);
  return null;
}

export function retryAfterMs(value, now = 0) {
  if (value === null || value === undefined || `${value}`.trim() === '') return null;
  const text = `${value}`.trim();
  if (/^\d+(?:\.\d+)?$/u.test(text)) return Math.max(0, Math.ceil(Number(text) * 1_000));
  const date = Date.parse(text);
  return Number.isFinite(date) ? Math.max(0, date - now) : null;
}

export function actionEffect({ before, after, result = {}, requestedValue } = {}) {
  if (typeof result.filled === 'boolean' && typeof requestedValue === 'string' && result.committed !== true
    && (before || result.filled === true)) {
    // A disagreement with the request alone does not prove that nothing
    // moved. Only the actual before/after read can establish that signal.
    if (typeof after?.value !== 'string') return 'unread';
    // A field that holds what was asked is satisfied, even when it held it before (a repeated fill is no sign of a
    // refusing page, and never builds toward rate_limited; review P2, 21 Oct 2026).
    if (after.valueMatches === true || after.value === requestedValue) return null;
    if (typeof before?.value === 'string' && before.valueComparable !== false && after.valueComparable !== false && after.value === before.value) return 'unchanged';
    return 'differs';
  }
  if (result.activated !== true && result.toggled !== true && result.pressed !== true) return null;
  if (!toggleFamily(before) || !after) return null;
  return ['label', 'pressed', 'checked'].every(key => before[key] === after[key]) ? 'unchanged' : null;
}

export function classifyActionNotice({ notice, status, retryAfter, now = 0, effect, occurrences = 0,
  requestedValue, controlLabel, visuallyHidden = false, role, inMediaPlayer = false } = {}) {
  const said = boundedNotice(actionNoticeText(notice, { requestedValue, controlLabel, visuallyHidden, role, inMediaPlayer }));
  const retry = retryAfterMs(retryAfter, now);
  const rate = isRateNotice(said)
    || status === 429 || status === 503
    || effect === 'unchanged' && occurrences >= ACTION_NOTICE_RULES.unchangedThreshold;
  return { ...(said ? { notice: said } : {}), ...(effect ? { effect } : {}), ...(retry !== null ? { retryAfterMs: retry } : {}), ...(rate ? {
    refused: 'rate_limited', ...(Number.isSafeInteger(status) ? { status } : {}),
    ...(occurrences > 0 ? { occurrences } : {}),
  } : {}) };
}

// These are closed observations, never guesses from a URL query or notice wording.
export const ACTION_NOTICE_SEEN = Object.freeze(['shown', 'gone', 'unrendered']);
export const ACTION_NOTICE_PROGRESS = Object.freeze(['document', 'path', 'target', 'state', 'value']);
export const ACTION_NOTICE_BASIS = Object.freeze(['notice.shown', 'notice.gone', 'http', 'http.document', 'repeat']);
export function actionExecuted(result = {}) {
  return result?.ok === true || ['activated', 'filled', 'toggled', 'pressed', 'sent', 'attached', 'dropped',
    'searched', 'dismissed', 'hovered', 'scrolled', 'dragged', 'uploaded', 'dispatched', 'advanced', 'refined']
    .some(key => Boolean(result?.[key]));
}
export function actionProgress({ result = {}, executed = actionExecuted(result), before, after, target,
  begin, take, requestedValue, documentRefused = false } = {}) {
  if (!executed) return null;
  const nextDocument = begin && take?.missing === true && begin.doc !== undefined && take.doc !== undefined && begin.doc !== take.doc;
  if (begin?.frameUrl && take?.frameUrl) {
    try {
      const first = new URL(begin.frameUrl), last = new URL(take.frameUrl);
      if (first.origin !== last.origin || first.pathname !== last.pathname)
        return nextDocument && !documentRefused ? 'document' : 'path';
    } catch { /* no document path observation */ }
  }
  // A replacement document at the same path is a round trip, not a lost
  // target or changed field. Query/hash changes do not establish progress.
  if (nextDocument) return null;
  if (target === 'gone') return 'target';
  if (toggleFamily(before) && after && ['label', 'pressed', 'checked'].some(key => before[key] !== after[key])) return 'state';
  if (typeof requestedValue === 'string' && before && after && before.valueMatches !== true
    && before.value !== requestedValue && (after.valueMatches === true || after.value === requestedValue)) return 'value';
  return null;
}
export function actionRateVerdict({ executed = false, progress = null, notices = [], http = null, repeat = false } = {}) {
  const grade = notices.filter(item => (item.doc === 'own' || item.doc === 'next' && item.ownNext === true) && item.fresh === true
    && ['shown', 'gone'].includes(item.seen)
    && isRateNotice(item.said ?? ''));
  const strong = progress === 'path' || progress === 'document';
  const rateHttp = http?.status === 429 || http?.status === 503;
  const refused = rateHttp || grade.some(item => item.modal && item.seen === 'shown')
    || (grade.length > 0 || repeat) && (!executed || !progress || !strong && grade.some(item => item.seen === 'shown'));
  if (!refused) return {};
  const basis = grade.some(item => item.seen === 'shown') ? 'notice.shown'
    : grade.some(item => item.seen === 'gone') ? 'notice.gone'
    : rateHttp ? http.kind === 'document' && http.missing ? 'http.document' : 'http' : 'repeat';
  return { refused: 'rate_limited', basis };
}

export function actionBackoff({ signals = 0, random = 0.5, retryAfterMs: retry = 0 } = {}) {
  if (!(signals > 0)) return 0;
  const rules = ACTION_NOTICE_RULES;
  const exponential = rules.baseMs * rules.factor ** Math.min(20, signals - 1);
  const jitter = 1 + (Math.max(0, Math.min(1, random)) * 2 - 1) * rules.jitter;
  return Math.min(rules.capMs, Math.max(Math.ceil(exponential * jitter), Number.isFinite(retry) ? retry : 0));
}
