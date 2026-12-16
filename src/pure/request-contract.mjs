// REQUEST33 ([C002], [C005], [C006], [C013], [C014]): the contract one request pair runs under. Which form it ran
// in and who declared that; the identity and state fields of the readback that must equal declared values; how long
// the after-read may wait. Pure: plain JSON in and out, no I/O, no clock. Declared values are typed words: they stay
// execution-local and are never written to a row; only their digest (computed by the caller) leaves.
export const REQUEST_CONTRACT_SCHEMA = 'apc-request-contract.v1';
export const REQUEST_FORMS = Object.freeze(['before_after_readback', 'read_write_read']);
export const REQUEST_FORM_DECLARERS = Object.freeze(['selector', 'agent', 'policy']);
export const REQUEST_WAIT_DEFAULT_MS = 10_000;
export const REQUEST_WAIT_MAX_MS = 30_000;
export const REQUEST_READ_INTERVAL_MS = 500;
const MAX_CLAUSES = 16;
const MAX_VALUE_BYTES = 1024;
const SEGMENT = /^[A-Za-z0-9_$-]{1,64}$/u;
const FORBIDDEN = new Set(['__proto__', 'constructor', 'prototype']);
const refuse = reason => ({ ok: false, reason });
const utf8Length = value => { let bytes = 0; for (const point of value) { const code = point.codePointAt(0); bytes += code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4; } return bytes; };

/** `{"a.b": "x"}` → clauses `[{path:['a','b'], equals:'x'}]`, or a closed refusal. */
export function requestExpectClauses(expect) {
  if (expect === null || typeof expect !== 'object' || Array.isArray(expect)) return refuse('request_expect_invalid');
  const entries = Object.entries(expect);
  if (entries.length < 1 || entries.length > MAX_CLAUSES) return refuse('request_expect_invalid');
  const clauses = [];
  for (const [key, value] of entries) {
    const path = key.split('.');
    if (path.some(segment => !SEGMENT.test(segment) || FORBIDDEN.has(segment))) return refuse('request_expect_path_invalid');
    if (!['string', 'number', 'boolean'].includes(typeof value)) return refuse('request_expect_value_invalid');
    const text = String(value);
    if (utf8Length(text) > MAX_VALUE_BYTES) return refuse('request_expect_value_invalid');
    clauses.push({ path, equals: text });
  }
  clauses.sort((left, right) => (left.path.join('.') < right.path.join('.') ? -1 : 1));
  return { ok: true, clauses };
}

/** The contract from what the agent asked. A form is declared or it is the selector's; nothing is inferred here. */
export function requestContract({ form = null, formDeclaredBy = null, expect, waitMs = REQUEST_WAIT_DEFAULT_MS, readChosenBy = null } = {}) {
  const parsed = requestExpectClauses(expect);
  if (!parsed.ok) return parsed;
  if (!Number.isSafeInteger(waitMs) || waitMs < 0 || waitMs > REQUEST_WAIT_MAX_MS) return refuse('request_wait_invalid');
  if (form !== null && !REQUEST_FORMS.includes(form)) return refuse('request_form_invalid');
  if (form === 'read_write_read' && !['agent', 'policy'].includes(formDeclaredBy)) return refuse('request_form_undeclared');
  if (form !== 'read_write_read' && formDeclaredBy !== null && formDeclaredBy !== 'selector') return refuse('request_form_invalid');
  // PROBE33: the agent named no read and the probe's leader stands in; admission checks it against the current catalog.
  if (readChosenBy !== null && readChosenBy !== 'probe') return refuse('request_read_chooser_invalid');
  return { ok: true, contract: { schema: REQUEST_CONTRACT_SCHEMA, form: form ?? 'before_after_readback',
    formDeclaredBy: form === 'read_write_read' ? formDeclaredBy : 'selector', clauses: parsed.clauses, waitMs, ...(readChosenBy ? { readChosenBy } : {}) } };
}

/** True only for a contract `requestContract` itself would build: exact keys, sorted clauses, a form with its declarer. */
export function checkedRequestContract(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value) || !Array.isArray(value.clauses)) return false;
  if (value.clauses.some(clause => clause === null || typeof clause !== 'object' || !Array.isArray(clause.path)
    || Object.keys(clause).sort().join() !== 'equals,path')) return false;
  const expect = Object.fromEntries(value.clauses.map(clause => [clause.path.join('.'), clause.equals]));
  const built = requestContract({ form: value.form, formDeclaredBy: value.formDeclaredBy === 'selector' ? null : value.formDeclaredBy, expect, waitMs: value.waitMs, readChosenBy: value.readChosenBy ?? null });
  return built.ok === true && JSON.stringify(built.contract) === JSON.stringify(value);
}

function lookup(root, path) {
  let current = root;
  for (const segment of path) {
    if (current === null || typeof current !== 'object') return undefined;
    if (!Object.prototype.hasOwnProperty.call(current, segment)) return undefined;
    current = current[segment];
  }
  return current;
}
/** Every clause on one parsed readback. `satisfied`: true, false, or null when the body is not JSON. */
export function evaluateRequestClauses(clauses, parsedBody) {
  if (parsedBody === undefined) return { satisfied: null, failed: null };
  for (let index = 0; index < clauses.length; index += 1) {
    const actual = lookup(parsedBody, clauses[index].path);
    if (!['string', 'number', 'boolean'].includes(typeof actual) || String(actual) !== clauses[index].equals) return { satisfied: false, failed: index };
  }
  return { satisfied: true, failed: null };
}

/**
 * [C006] over one run: confirmed, not_observed or unknown, the held-before fact apart.
 * A write the server refused is not a delivered act, so a false read after it is unknown and not not_observed.
 */
export function requestSettlement({ writeAccepted, after, before }) {
  const heldBefore = typeof before === 'boolean' ? before : null;
  if (after === true) return { settlement: writeAccepted === true ? 'confirmed' : 'unknown', heldBefore };
  if (after === false && writeAccepted === true) return { settlement: 'not_observed', heldBefore };
  return { settlement: 'unknown', heldBefore };
}
