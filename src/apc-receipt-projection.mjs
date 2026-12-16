// The account page projection's address helper, shared with act receipts.
// Display only: callers must retain the original URL for navigation, window
// following, revision comparisons and evidence.
export function publicUrl(value) {
  let parsed;
  try { parsed = new URL(value); } catch { return ''; }
  if (!['http:', 'https:'].includes(parsed.protocol)) return '';
  // Frame identities are bare origins, not root-page URLs. Preserve that
  // distinction instead of adding the URL parser's implicit root path.
  if (value === parsed.origin) return parsed.origin.slice(0, 512);
  return `${parsed.origin}${parsed.pathname}`.slice(0, 512);
}

const ACT_OPS = new Set(['navigate', 'back', 'forward', 'clickPhrase', 'click', 'check', 'fill', 'submit', 'press',
  'hover', 'scroll', 'drag', 'upload', 'download', 'dispatch', 'runFlow', 'search', 'refine', 'advance',
  'dismiss', 'dismissConsent', 'verify', 'waitFor', 'settle', 'primeOrigin', 'holdChallenge', 'challengeResolve',
  'identityNavigate', 'identityLogin', 'identityConnect', 'identityRespondChallenge',
  'brokerFill', 'brokerPersonalFill', 'brokerPrivateFill', 'brokerPrivatePaste', 'brokerHeadlessLogin', 'signIn']);
const READ_OPS = new Set(['read', 'text', 'extract', 'find', 'eval', 'readData', 'readDocument', 'network', 'responses',
  'document', 'localStorage', 'frameworkState', 'embeddedState', 'identityRead', 'firefoxRead']);
const operation = command => command?.op === 'identityPage' ? command.action : command?.op;
const addressField = key => /(?:url|urls|href|hrefs)$/iu.test(key)
  || ['page', 'landed', 'landedOn', 'accountPage', 'at', 'frame'].includes(key);

function receiptUrl(value) {
  if (/^https?:\/\//iu.test(value)) return publicUrl(value);
  if (value.startsWith('//')) {
    const absolute = publicUrl(`https:${value}`);
    return absolute ? absolute.slice('https:'.length) : '';
  }
  // Relative destinations (including query/fragment-only links) have no
  // origin of their own. Keep their route form without inventing a base.
  return value.split(/[?#]/u, 1)[0];
}

export function projectReceiptText(text) {
  // Driver errors, recovery hints, dialog messages and effect text may quote
  // the address too. This runs only on receipt metadata, never explicit reads.
  // Only HTTP(S) URLs or root-relative paths with a query/fragment are URL
  // evidence here. Bare #/? tokens and non-root paths can be ordinary prose;
  // typed address fields still project every relative destination below.
  return text.replace(/\S+/gu, token => {
    // A bare marker owns its whole token, even when its value quotes a path
    // or contains a scheme. Opening punctuation may wrap a real URL, but
    // must not let a path in the middle of ordinary prose become a URL.
    if (/^[\("'`\[{<]*[?#]/u.test(token)) return token;
    return token.replace(/(\bhttps?:\/\/\S+)|^([\("'`\[{<]*)(\/[^?#]*[?#]\S*)/giu,
      (_match, absolute, opening = '', relative) => {
        const url = absolute ?? relative;
        // Query/fragment content ends ONLY at whitespace or end of input. Quotes,
        // backticks and punctuation may be part of a token, not delimiters. Never
        // reattach a suffix from that content as presumed prose punctuation.
        if (/[?#]/u.test(url)) return opening + receiptUrl(url);
        const ending = /[),.;\]}"'<>`|]+$/u.exec(url)?.[0] ?? '';
        return `${receiptUrl(ending ? url.slice(0, -ending.length) : url)}${ending}`;
      });
  });
}

export function projectReceiptUrls(value, key = '') {
  if (typeof value === 'string') return addressField(key) ? receiptUrl(value) : projectReceiptText(value);
  if (Array.isArray(value)) return value.map(item => projectReceiptUrls(item, key));
  if (value === null || typeof value !== 'object') return value;
  return Object.fromEntries(Object.entries(value).map(([name, item]) =>
    [projectReceiptText(name), projectReceiptUrls(item, name)]));
}

export function projectActReceipt(payload, command, viewCommand = null) {
  // finish is answer evidence, like an explicit read, not an act receipt.
  if (!ACT_OPS.has(operation(command))) return payload;
  // The owner supplies the resolved request (including waitFor -> find and
  // account read -> text). Only this step's matching root view is an explicit
  // read. Reader-looking objects elsewhere are ordinary receipt metadata.
  const reader = operation(viewCommand);
  let projected;
  if (command?.then != null && READ_OPS.has(reader) && operation(payload?.view) === reader) {
    const { view, ...receipt } = payload;
    projected = { ...projectReceiptUrls(receipt), view };
  } else {
    projected = projectReceiptUrls(payload);
  }
  // EDGE-NAV K3: a navigate that moved within its document (sameDocument) keeps the fragment it moved to, when the
  // fragment is a plain anchor name (a letter first; no '=', '&', '/' or '?'; at most 64 characters; never 20 or more
  // with a digit, a token's shape): the agent asked for that place. Any other fragment is withheld as before.
  if (operation(command) === 'navigate' && payload?.sameDocument === true && typeof payload.page?.url === 'string'
    && typeof projected.page?.url === 'string') {
    let hash = '';
    try { hash = new URL(payload.page.url).hash; } catch { hash = ''; }
    if (/^#[A-Za-z][\w.~:-]{0,63}$/u.test(hash) && !(hash.length > 20 && /\d/u.test(hash))) projected.page = { ...projected.page, url: `${projected.page.url}${hash}` };
  }
  // The owner attaches already credential-masked server-call diagnostics.
  // Their query explains the failure (for example page=null); keep the root
  // array verbatim without exempting similarly named nested receipt metadata.
  if (Array.isArray(payload?.failedCalls)) projected.failedCalls = payload.failedCalls;
  // Failed replies carry caller diagnostics verbatim, only at the root and
  // only for strings. Journal redaction is a separate owner-side boundary;
  // nested errors and act-receipt URL fields still use the projection above.
  if (payload?.ok === false) {
    for (const key of ['error', 'message']) {
      if (typeof payload[key] === 'string') projected[key] = payload[key];
    }
  }
  return projected;
}
