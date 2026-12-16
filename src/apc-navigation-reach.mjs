// TIGHTEN20 D (reworked 20 Oct): a navigate that fails with a connection-class error says whether this
// machine could reach the site, read from the record APC's own tunnel kept of that very connection (every
// browser connection goes through the tunnel). This module resolves, connects and sends nothing: the
// sentence reads what already happened, so a site never sees a connection the browser did not make.

export const CONNECTION_ERRORS = Object.freeze([
  'ERR_TUNNEL_CONNECTION_FAILED', 'ERR_CONNECTION_TIMED_OUT', 'ERR_CONNECTION_REFUSED',
  'ERR_CONNECTION_RESET', 'ERR_NAME_NOT_RESOLVED', 'ERR_ADDRESS_UNREACHABLE',
]);
export function navigationConnectionError(error) {
  return CONNECTION_ERRORS.find(code => new RegExp(`\\b${code}\\b`, 'u').test(String(error ?? ''))) ?? null;
}
export function reachTarget(url) {
  try {
    const target = new URL(url);
    if (!['http:', 'https:'].includes(target.protocol)) return null;
    return { host: target.hostname.replace(/^\[|\]$/gu, ''), port: Number(target.port || (target.protocol === 'https:' ? 443 : 80)) };
  } catch { return null; }
}

// A record older than this belongs to an earlier page, not to the navigate that just failed.
export const RECENT_MS = 120_000;
const REASONS = Object.freeze({
  ENOTFOUND: 'the name did not resolve', EAI_NONAME: 'the name did not resolve',
  EAI_AGAIN: 'the name lookup was temporarily unavailable', ETIMEOUT: 'the name lookup timed out',
  ECONNREFUSED: 'the host refused the connection', ECONNRESET: 'the connection was reset',
  EHOSTUNREACH: 'the host was unreachable', ENETUNREACH: 'the network was unreachable',
  ETIMEDOUT: 'the connect timed out',
});

// record: the tunnel's { last, failure } for host:port (each { kind, at, code?, ms?, address? }), or null.
export function reachSentence({ host, port }, record, { now = Date.now() } = {}) {
  const target = `${host.includes(':') ? `[${host}]` : host}:${port}`;
  const recent = item => item && Number.isFinite(item.at) && now - item.at <= RECENT_MS ? item : null;
  const last = recent(record?.last), failure = recent(record?.failure);
  const resolved = item => typeof item?.address === 'string' && item.address !== host
    ? `; the name resolved to ${item.address}` : '';
  if (!last && !failure) {
    return `APC's tunnel holds no recent connection record for ${target}; whether this machine can reach it is unknown`;
  }
  // The connection opened after the last failure: the navigate failed later than the connect.
  if (!failure || (last?.kind === 'connected' && last.at > failure.at)) {
    return `this machine reached ${target} through APC's tunnel${resolved(last)}; the navigation failed after the connection opened (TLS or the site)`;
  }
  if (failure.kind === 'closed_by_site') {
    return `this machine reached ${target}${resolved(failure)}; the site then ${failure.code === 'ECONNRESET' ? 'reset' : 'closed'} the connection (the site or a block)`;
  }
  const reason = failure.kind === 'timeout' ? `no answer within ${Math.round((failure.ms ?? 0) / 1000)} s`
    : REASONS[failure.code] ?? `the connection failed${failure.code ? ` (${failure.code})` : ''}`;
  return `this machine could not reach ${target} (${reason})${resolved(failure)}; the site, the network or a block, not the browser`;
}

// outcomeFor(host, port) returns the tunnel's record; injected so tests run without a tunnel.
export async function addNavigationReach(command, reply, { outcomeFor = () => null, now } = {}) {
  // EDGE-NAV K10: a refusal in closed words carries the browser's short error name in `detail` (its raw text no longer
  // reaches `error`); an older reply still says it in `error`.
  if (command?.op !== 'navigate' || reply?.ok !== false
    || !(navigationConnectionError(reply.detail) || navigationConnectionError(reply.error))) return reply;
  const asked = reachTarget(command.url);
  if (!asked) return reply;
  try {
    let target = asked, record = outcomeFor(asked.host, asked.port) ?? null;
    // A cleartext address on the default port is upgraded by the tunnel: its connection is the https one.
    if (record === null && /^http:/iu.test(String(command.url)) && asked.port === 80) {
      const upgraded = { ...asked, port: 443 }, other = outcomeFor(upgraded.host, upgraded.port) ?? null;
      if (other !== null) { target = upgraded; record = other; }
    }
    reply.reach = reachSentence(target, record, { now: now ?? Date.now() });
  } catch {
    reply.reach = `APC's tunnel record for ${asked.host}:${asked.port} could not be read; whether this machine can reach it is unknown`;
  }
  return reply;
}
