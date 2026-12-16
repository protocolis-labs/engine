// LOSTWRITE01431 round 4 (the routing seat's ruling of 6 Dec 2026, 18:40Z): "kept" is decided by ONE table, keyed by the MEANING OF
// THE SAVED FIELD the broker released (it always knows which field it filled), never by the box's autocomplete. A box that holds the
// value in the page's own FORM keeps it ('reformatted'); anything else the box holds is another value ('different'); an empty box
// lost it ('lost'). Used by every write path: brokerPrivateFill and brokerFill (the browser port's read-back, src/apc-broker-browser-
// port.mjs) and brokerPersonalFill (the autofill port's settled read, src/apc-broker-autofill-port.mjs). keptWord is composed into
// those page functions by its own source text, so it imports nothing, closes over nothing and reads no ambient state.
//
// The table (one kept form, one not kept, per line, in tests/lostwrite01431-kept-table.test.mjs):
//   card-number  digits compared; spaces/dashes, and a mask of one mask sign (two or more) showing the same last four, are form
//   expiry       the numeric month and year compared (01 = 1; 29 = 2029; separators free, none included: 1129, 112029, and
//                a year-first 2029-11 as a month box holds it); month, year: the one number
//   postal       letters and digits compared, ignoring case; leading zeros KEPT (02134 is not 2134); spaces/dashes free
//   phone        digits compared; a leading + or country code the page adds is form only where the saved digits end the box's
//   name         a person's or holder's name, a street, a city: ignoring case, whitespace collapsed
//   region       a country or a state: ignoring case, or the same place by the code<->name mapping (sameRegion, the caller's)
//   email        the local part exact, the domain ignoring case ('+tag' stripped is another address)
//   iban         letters and digits compared, ignoring case; spaces free (a page that groups it in fours keeps it)
//   national-id  an SSN or a national id number: letters and digits compared, ignoring case; spaces, dashes and dots free
//   exact        a security code, a one-time code, a PIN, a password, a secret, a username, an unknown or custom field: EXACT
//                (a username or login whose written value is an email address is that address: the email row)
// A kind not in the table is exact.
export const KEPT_KINDS = Object.freeze(['card-number', 'expiry', 'month', 'year', 'postal', 'phone', 'name', 'region', 'email', 'iban', 'national-id', 'exact']);

/** 'exact' | 'reformatted' | 'different' | 'lost': what the box holds now against what was written, for a saved field of `kind`. */
export function keptWord(kind, expected, now, sameRegion = null) {
  const text = value => `${value ?? ''}`.normalize('NFKC');
  const was = text(expected), is = text(now);
  if (is === was) return 'exact';
  if (is.trim() === '') return 'lost';
  const digits = value => value.replace(/\D+/gu, '');
  const words = value => value.replace(/\s+/gu, ' ').trim().toLowerCase();
  const year = value => (/^\d{2}$/u.test(value) ? 2000 + Number(value) : /^\d{4}$/u.test(value) ? Number(value) : NaN);
  const groups = value => value.match(/\d+/gu) ?? [];
  let same = false;
  if (kind === 'card-number') {
    const saved = digits(was), shown = digits(is);
    const mask = is.match(/^[\s-]*([•●∙·*xX])\1{1,}[\s•●∙·*xX-]*(\d{4})$/u);
    same = saved.length > 4 && (shown === saved || (mask !== null && mask[2] === saved.slice(-4) && !/\d/u.test(is.slice(0, -4))));
  } else if (kind === 'expiry') {
    // (month, year) of either side, whatever the separators: two groups month-first (11/29, 11 / 2029) or year-first (2029-11,
    // as a month box holds it), or one block of 3 to 6 digits read month-first (129, 1129, 12029, 112029).
    const monthYear = value => {
      const g = groups(value);
      let m = null, y = NaN;
      if (g.length === 2 && g[0].length === 4 && g[1].length <= 2) { m = Number(g[1]); y = year(g[0]); }
      else if (g.length === 2 && g[0].length <= 2) { m = Number(g[0]); y = year(g[1]); }
      else if (g.length === 1 && g[0].length >= 3 && g[0].length <= 6) {
        const block = g[0], cut = block.length === 3 || block.length === 5 ? 1 : 2;
        m = Number(block.slice(0, cut)); y = year(block.slice(cut));
      }
      return m !== null && m >= 1 && m <= 12 && Number.isFinite(y) ? [m, y] : null;
    };
    const a = monthYear(was), b = monthYear(is);
    same = a !== null && b !== null && a[0] === b[0] && a[1] === b[1];
  } else if (kind === 'month') {
    same = /^\d{1,2}$/u.test(was.trim()) && /^\d{1,2}$/u.test(is.trim()) && Number(was) === Number(is);
  } else if (kind === 'year') {
    same = Number.isFinite(year(was.trim())) && year(was.trim()) === year(is.trim());
  } else if (kind === 'postal') {
    const plain = value => value.replace(/[\s-]+/gu, '').toLowerCase();
    same = plain(was) !== '' && plain(was) === plain(is);
  } else if (kind === 'phone') {
    const saved = digits(was), shown = digits(is);
    same = saved.length >= 4 && (shown === saved || (shown.endsWith(saved) && shown.length - saved.length <= 3));
  } else if (kind === 'name') {
    same = words(was) !== '' && words(was) === words(is);
  } else if (kind === 'region') {
    same = (words(was) !== '' && words(was) === words(is)) || (typeof sameRegion === 'function' && sameRegion(is, was) === true);
  } else if (kind === 'iban' || kind === 'national-id') {
    const plain = value => value.replace(kind === 'iban' ? /\s+/gu : /[\s.-]+/gu, '').toLowerCase();
    same = plain(was) !== '' && /^[\p{L}\p{N}]+$/u.test(plain(was)) && plain(was) === plain(is);
  } else if (kind === 'email') {
    const split = value => { const at = value.trim().lastIndexOf('@'); return at < 1 ? null : [value.trim().slice(0, at), value.trim().slice(at + 1).toLowerCase()]; };
    const a = split(was), b = split(is);
    same = a !== null && b !== null && a[0] === b[0] && a[1] === b[1];
  }
  return same ? 'reformatted' : 'different';
}

/** The table's kind for a saved field, by the field's own name (a vault field label, or a personal-fill part); unknown: 'exact'.
 *  (A username or login field whose written value is an email address means that address: the email row.) */
export function keptKindOf(field, written = null) {
  const name = ` ${`${field ?? ''}`.normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim()} `;
  if (name.trim() === '') return 'exact';
  // A postal code is no code to keep exact (its own row); then secrets and codes: a username is no name, a PIN no number to reformat.
  if (/ (?:postal|postcode|post code|zip|zip code) /u.test(name)) return 'postal';
  if (/ (?:iban|international bank account number) /u.test(name)) return 'iban';
  if (/ (?:ssn|social security|social security number|social insurance number|sin|national id|national identity|national identification|national insurance|nin|id number|identity number|identification number) /u.test(name)) return 'national-id';
  // A security answer is a secret, though its label names a name (mother's maiden name, pet's name): exact.
  if (/ (?:maiden|security answer|secret answer|security question|pet s name|pets name) /u.test(name)) return 'exact';
  // One box for either (email or phone): the written value says which.
  if (/ (?:e ?mail) /u.test(name) && / (?:phone|tel|telephone|mobile|cell) /u.test(name)) return /@/u.test(`${written ?? ''}`) ? 'email' : 'phone';
  if (/ (?:user ?name|login|user id|sign in) /u.test(name) && /^[^\s@]+@[^\s@]+\.[^\s@]+$/u.test(`${written ?? ''}`.normalize('NFKC').trim())) return 'email';
  if (/ (?:password|passcode|passphrase|secret|token|pin|cvc|cvv|csc|cid|security code|one time|otp|totp|code|user ?name|login|account number|routing|tax) /u.test(name)) return 'exact';
  if (/ (?:card number|cc number|cardnumber|credit card|debit card) /u.test(name) || name.trim() === 'number') return 'card-number';
  if (/ expir\w* (?:month|year) /u.test(name)) return / month /u.test(name) && / year /u.test(name) ? 'expiry' : / month /u.test(name) ? 'month' : 'year';
  if (/ (?:expiry|expiration|expires|exp date|valid thru|valid until|cc exp) /u.test(name)) return 'expiry';
  if (/ (?:postal|postcode|post code|zip|zip code) /u.test(name)) return 'postal';
  if (/ (?:phone|tel|telephone|mobile|cell) /u.test(name)) return 'phone';
  if (/ (?:e ?mail) /u.test(name)) return 'email';
  if (/ (?:country|state|province|region|county) /u.test(name)) return 'region';
  if (/ (?:name|holder|cardholder|street|address|address line|line 1|line 2|city|town|suburb|district|company|organization|organisation) /u.test(name)) return 'name';
  return 'exact';
}
