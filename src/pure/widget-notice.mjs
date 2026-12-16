// DEADEND23 D6. JSON in/out; no DOM, I/O, clock or platform state.
// Self-contained so the same rule can be composed into the existing widget read.
import { STOPWORDS } from './ui-vocabulary.mjs';
export function widgetNotice(input) {
  const menu = ['menuitem', 'menuitemradio', 'menuitemcheckbox'];
  const kind = menu.includes(input?.kind) || input?.kind === 'option' ? input.kind
    : input?.kind === 'group' && menu.includes(input?.role) ? input.role : null;
  // The surface-actions refusal and no-results patterns are reused verbatim.
  const REFUSAL_WORDS = /\b(?:errors?|invalid|required|must|incorrect|wrong|failed|failure|denied|rejected|unable|cannot|can['’]t|not (?:valid|allowed|available|found|supported|recognized)|please (?:enter|provide|select|fill|choose|correct|check|try))\b/iu;
  const NONE = /\b(?:no|zero|0)\s+(?:(?:matching|relevant)\s+)?(?:results?|matches|items?|records?|entries|documents?|products?|articles?|hits|papers?|pages?)\b|\bnothing\s+(?:was\s+)?(?:found|matched|matches)\b|\b(?:did\s+not|didn['’]t|does\s+not|doesn['’]t)\s+match\b|\bproduced\s+no\s+results\b|\b(?:could\s+not|couldn['’]t|can['’]t|cannot|unable\s+to)\s+find\b|\bno\s+(?!longer\b)\S+(?:\s+\S+){0,2}\s+(?:were\s+|was\s+)?found\b/iu;
  // Kept inside the portable function: it is serialized into the isolated
  // widget reader. Ordinary validation counts are not rate restrictions.
  // Canonical, portable rate matcher table. Keep this inside the function:
  // widgetNotice is serialized into the isolated page reader as a standalone function.
  const RATE_NOTICE_PATTERNS = [
    '\\brate[ -]?limit(?:ed|ing)?\\b',
    '\\btoo many (?:\\w+(?:-\\w+)* ){0,2}(?:requests|attempts|tries|retries|log-?ins|sign-?ins|codes|calls|messages)\\b',
    '\\b(?:RATE_LIMIT_EXCEEDED|TOO_MANY_REQUESTS|RATE_LIMITED|RATELIMIT)\\b',
    '\\btry again later\\b',
    '\\bslow down\\b',
  ];
  const isRateNotice = text => RATE_NOTICE_PATTERNS.some(pattern => new RegExp(pattern, 'iu').test(`${text ?? ''}`));
  const refused = text => REFUSAL_WORDS.test(text) || NONE.test(text) || isRateNotice(text) || /\bcould(?:\s+not|n['’]t)\b/iu.test(text);
  switch (input?.op) {
    case 'names-choice': {
      // DEADEND23B L1: complete letter words only, without K21's prefix or
      // numeric matching. The caller supplies the choice's masked own name.
      const words = text => (`${text ?? ''}`.normalize('NFKC').toLowerCase().replace(/\[masked\]/gu, '').match(/\p{L}+/gu) ?? [])
        .filter(word => Array.from(word).length >= 3 && !STOPWORDS.includes(word));
      if (!Array.isArray(input.siblings) || !input.siblings.every(name => typeof name === 'string')) return {};
      const shared = new Set(input.siblings.flatMap(words));
      const chosen = new Set(words(input.name).filter(word => !shared.has(word)));
      return words(input.text).some(word => chosen.has(word)) ? { namesChoice: true } : {};
    }
    case 'kind': return kind ? { kind } : {};
    case 'ratePatterns': return { patterns: RATE_NOTICE_PATTERNS };
    case 'changed': {
      if (!Array.isArray(input.before) || !Array.isArray(input.after)) return {};
      const valid = entry => entry && typeof entry.mark === 'string' && Number.isSafeInteger(entry.length) && entry.length >= 0;
      if (!input.before.every(valid) || !input.after.every(valid)) return {};
      const old = new Map(input.before.map(entry => [entry.mark, entry.length]));
      const fresh = input.after.find(entry => entry.length > 0 && (!old.has(entry.mark) || old.get(entry.mark) === 0));
      return fresh ? { mark: fresh.mark } : {};
    }
    case 'refusal': return typeof input.text === 'string' && refused(input.text) ? { refused: true } : {};
    case 'confirm': {
      if (!kind || input.gone !== true || input.popupClosed !== true || typeof input.notice !== 'string' || !input.notice.trim() || refused(input.notice)) return {};
      return { widget: { kind, confirmed: 'notice', notice: Array.from(input.notice).slice(0, 200).join('') } };
    }
    default: return {};
  }
}

export const widgetNoticeSource = widgetNotice.toString().replace('STOPWORDS', JSON.stringify(STOPWORDS));

// These host helpers use the same table that powers the serialized widget matcher.
export function rateNoticePatterns() {
  return widgetNotice({ op: 'ratePatterns' }).patterns;
}

export function isRateNotice(text) {
  return rateNoticePatterns().some(pattern => new RegExp(pattern, 'iu').test(`${text ?? ''}`));
}
