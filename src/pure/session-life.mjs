// AGENTSET20: JSON in/out; the caller supplies time. null means no limit.
export const MAX_SESSION_DURATION_MS = 2147483647;
export function parseDuration(value, { idle = false, max = MAX_SESSION_DURATION_MS } = {}) {
  if (value === null || value === 'never' || (idle && value === 'keep')) return null;
  let ms = value;
  if (typeof value === 'string') {
    const units = { d: 86400000, day: 86400000, days: 86400000, h: 3600000, hour: 3600000, hours: 3600000,
      m: 60000, minute: 60000, minutes: 60000, s: 1000, second: 1000, seconds: 1000, ms: 1 };
    let rest = value.trim().toLowerCase(); ms = 0;
    if (!rest) throw new Error('duration must name a time or never');
    while (rest) {
      const match = rest.match(/^(\d+(?:\.\d+)?)\s*(milliseconds?|minutes?|seconds?|hours?|days?|ms|d|h|m|s)\s*/u);
      if (!match) throw new Error('duration must be milliseconds, 5h, 5 hours, 90m, 1h30m, 2d or never' + (idle ? ' or keep' : ''));
      ms += Number(match[1]) * (match[2].startsWith('millisecond') ? 1 : units[match[2]]);
      rest = rest.slice(match[0].length);
    }
  }
  if (!Number.isSafeInteger(ms) || ms < 60000 || ms > max) throw new Error(`duration must be at least 60000 ms and at most ${max} ms`);
  return ms;
}
export function durationWords(ms) {
  if (ms === null || ms === undefined || ms === 'keep') return 'never';
  if (ms === 0) return '0 seconds';
  let left = ms;
  const parts = [];
  for (const [unit, size] of [['day', 86400000], ['hour', 3600000], ['minute', 60000], ['second', 1000], ['millisecond', 1]]) {
    const count = Math.floor(left / size); left %= size;
    if (count) parts.push(`${count} ${unit}${count === 1 ? '' : 's'}`);
  }
  return parts.join(' ');
}
export function parseCloseAt(value, { now }) {
  if (typeof value !== 'string') throw new Error('closeAt must be an ISO time or local time of day such as 11:30 pm');
  const text = value.trim();
  const local = text.match(/^(\d{1,2}):(\d{2})\s*(am|pm)?$/iu);
  let time;
  if (local) {
    let hour = Number(local[1]); const minute = Number(local[2]), period = local[3]?.toLowerCase();
    if (minute > 59 || hour > (period ? 12 : 23) || (period && hour < 1)) throw new Error('closeAt has an invalid local time');
    if (period) hour = hour % 12 + (period === 'pm' ? 12 : 0);
    const next = new Date(now); next.setHours(hour, minute, 0, 0);
    if (next.getTime() <= now) next.setDate(next.getDate() + 1);
    time = next.getTime();
  } else {
    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2})?$/u.test(text)) throw new Error('closeAt must be an ISO time or local time of day such as 11:30 pm');
    const parts = text.match(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?/u);
    const [, year, month, day, hour, minute, second = '0'] = parts;
    const endOfMonth = new Date(0); endOfMonth.setUTCFullYear(Number(year), Number(month), 0);
    if (Number(month) < 1 || Number(month) > 12 || Number(day) < 1 || Number(day) > endOfMonth.getUTCDate()
      || Number(hour) > 23 || Number(minute) > 59 || Number(second) > 59) throw new Error('closeAt has an invalid ISO time');
    time = Date.parse(text);
  }
  if (!Number.isFinite(time) || time - now < 60000 || time - now > MAX_SESSION_DURATION_MS) throw new Error(`closeAt must be at least 60 seconds and at most ${MAX_SESSION_DURATION_MS} ms from now`);
  return time;
}
function longest(candidates) {
  return candidates.reduce((best, next) => best.value === null ? best : next.value === null || next.value > best.value ? next : best);
}
export function effectiveIdle({ sites = [], visitedOrigins = [], defaultMs = null, override } = {}) {
  if (override !== undefined) return { value: override, source: 'this session' };
  const origins = [...visitedOrigins];
  if (!origins.length) return { value: defaultMs, source: 'the default' };
  return longest(origins.map(origin => {
    const rule = sites.find(row => row.origin === origin && row.idle !== undefined);
    return rule ? { value: rule.idle === 'keep' ? null : rule.idle, source: `site rule: ${origin}` }
      : { value: defaultMs, source: `the default for ${origin}` };
  }));
}
export function sessionIdleLimit(sites = [], visitedOrigins = [], defaultMs = null, override) {
  return effectiveIdle({ sites, visitedOrigins, defaultMs, override }).value;
}
export function effectiveDeadline({ sites = [], visits = [], defaultMs = null, openedAt, closeAt } = {}) {
  if (closeAt !== undefined) return { value: closeAt, source: 'this session' };
  const fallback = { value: defaultMs === null ? null : openedAt + defaultMs, source: 'the default' };
  if (!visits.length) return fallback;
  return longest(visits.map(({ origin, firstVisitedAt }) => {
    const rule = sites.find(row => row.origin === origin && row.closeAfter !== undefined);
    return rule ? { value: rule.closeAfter === null ? null : firstVisitedAt + rule.closeAfter, source: `site rule: ${origin}` }
      : { ...fallback, source: `the default for ${origin}` };
  }));
}
export function changeSessionPlan(plan, command, { now }) {
  const next = { ...plan };
  if (Object.hasOwn(command, 'closeIn') && Object.hasOwn(command, 'closeAt')) throw new Error('use closeIn or closeAt, not both');
  if (Object.hasOwn(command, 'closeIn')) {
    if (command.closeIn === null) delete next.closeAt;
    else { const ms = parseDuration(command.closeIn); next.closeAt = ms === null ? null : now + ms; }
  }
  if (Object.hasOwn(command, 'closeAt')) next.closeAt = parseCloseAt(command.closeAt, { now });
  if (Object.hasOwn(command, 'idle')) {
    if (command.idle === 'default') delete next.idle;
    else next.idle = parseDuration(command.idle, { idle: true });
  }
  return next;
}
