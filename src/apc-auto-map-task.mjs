// turn one already-recorded browser action into a value-free stepped-operation proposal.
// This module never sends requests. Callers provide recorder metadata only; values and bodies are never copied out.
import { createHash } from 'node:crypto';

const SCHEMA = 'apc-auto-map-task-draft.v1';
const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const SAFE_NAME = /^[A-Za-z][A-Za-z0-9_.-]{0,63}$/u; // a name of ours: an operation, an input, a secret
const FIELD_NAME = /^[^\s{}\[\]"']{1,80}$/u; // a site's own field name, kept as it is (`__token`, `user[name]`)
const secretName = name => /pass(word)?|token|cookie|authorization|csrf|secret|credential|otp|bearer|key|private/iu.test(name);
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex').slice(0, 16);
const safeUrl = value => { try { const url = new URL(value); url.hash = ''; url.username = ''; url.password = ''; return url.href; } catch { return null; } };
const route = value => { const url = safeUrl(value); if (!url) return null; const parsed = new URL(url); return `${parsed.origin}${parsed.pathname}`; };

// A sent field: where its value came from. `input` is the form's name for it where the form gave one (the act's label
// beside it); `ambiguous` says two acts typed one value under two names.
function fieldMeta(fields = []) {
  if (!Array.isArray(fields)) return [];
  return fields.filter(item => item && typeof item.name === 'string' && FIELD_NAME.test(item.name)).map(item => ({
    name: item.name, type: item.type === 'number' || item.type === 'boolean' ? item.type : 'string',
    ...(item.source ? { source: item.source === 'typed_or_chosen' ? 'input' : item.source } : {}),
    ...(item.source === 'typed_or_chosen' ? { input: SAFE_NAME.test(item.input ?? '') ? item.input : item.name, ...(typeof item.label === 'string' && item.label ? { label: item.label } : {}), ...(item.ambiguous === true ? { ambiguous: true } : {}) } : {}),
    // A typed value whose field is named like a secret (a password, a code) is never an input. A hidden form field is
    // not that: named `token` or `csrf`, it is still sent, from its extraction.
    ...(item.secret === true || (item.source === 'typed_or_chosen' && secretName(item.name)) ? { secret: true } : {}),
  }));
}
function formMeta(form) {
  if (!form || typeof form.address !== 'string') return null;
  return { address: safeUrl(form.address), method: `${form.method ?? 'GET'}`.toUpperCase(), action: safeUrl(form.action), ...(typeof form.pressed === 'string' ? { pressed: form.pressed } : {}),
    // The record the pressed form acts on (a digest and its place, never the value) and the page's twin forms.
    ...(Number.isInteger(form.twins) ? { twins: form.twins } : {}), ...(form.record && typeof form.record === 'object' ? { record: { name: form.record.name, ...(form.record.ambiguous === true ? { ambiguous: true } : {}), ...(typeof form.record.source === 'string' ? { source: form.record.source } : {}), ...(Number.isInteger(form.record.segment) ? { segment: form.record.segment } : {}), ...(Number.isInteger(form.record.pageSegment) ? { pageSegment: form.record.pageSegment } : {}), ...(typeof form.record.field === 'string' ? { field: form.record.field } : {}) } } : {}),
    fields: (form.fields ?? []).filter(field => field && typeof field.name === 'string').map(field => ({ name: field.name, kind: field.kind, ...(field.input ? { input: field.input } : {}), ...(field.label ? { label: field.label } : {}), ...(field.ambiguous ? { ambiguous: true } : {}) })) };
}
function requestMetadata(request, index) {
  const method = `${request?.method ?? ''}`.toUpperCase();
  const url = safeUrl(request?.url);
  if (!url) return null;
  const body = request.bodyMeta && typeof request.bodyMeta === 'object' ? request.bodyMeta : null;
  return {
    name: SAFE_NAME.test(request.name ?? '') ? request.name : `step_${index + 1}`,
    method, route: route(url), url, resourceType: request.resourceType ?? null, document: request.resourceType === 'document',
    ...(body ? { body: { kind: body.kind ?? 'opaque', fields: fieldMeta(body.fields), ...(body.file === true ? { file: true } : {}) } } : {}),
    ...(request.redirectedFrom ? { redirectedFrom: safeUrl(request.redirectedFrom) } : {}),
    ...(Number.isInteger(request.actionSerial) ? { actionSerial: request.actionSerial } : {}),
    ...(Number.isInteger(request.documentGeneration) ? { documentGeneration: request.documentGeneration } : {}),
    ...(Number.isInteger(request.body?.status) ? { status: request.body.status } : {}),
    ...(request.body?.location ? { location: safeUrl(request.body.location) } : {}),
    shown: request.body?.shown ?? null,
    ...(request.body?.confirmationText ? { confirmationText: `${request.body.confirmationText}`.slice(0, 512) } : {}),
    ...(Array.isArray(request.body?.confirmationDropped) ? { confirmationDropped: request.body.confirmationDropped.slice(0, 8) } : {}),
    ...(Array.isArray(request.body?.taskEvidence) ? { taskEvidence: request.body.taskEvidence.map(item => item?.name).filter(name => SAFE_NAME.test(name ?? '')) } : []),
    ...(request.form ? { form: formMeta(request.form) } : {}),
    ...(request.background === true ? { background: true } : {}),
  };
}
// The commit is the sending request whose answer led to the confirmation: from the line's document back along the
// chain of redirects (`redirectedFrom`) to the mutating request that began it. The last send is not it: a tracking POST
// after the booking is not the booking.
// Every commit of a session: each confirmed document walked back, through its redirects, to the mutating request
// whose answer led to it. One session may hold several tasks; each gets its own draft.
function commitsFor(rows) {
  const found = [];
  for (let index = 0; index < rows.length; index += 1) {
    const row = rows[index];
    if (!row.confirmationText) continue;
    // A send is the commit by the pressed form on it, by a typed value in its body, or by being the document the press
    // navigated to. A stamp alone is not: the page's line lands on every request that followed the press (a tracking
    // beacon too); such a row is a commit only when a confirmed document leads back to it through its redirects.
    const own = row.form || (row.body?.fields ?? []).some(field => field.source === 'input') || row.resourceType === 'document';
    if (own && MUTATING.has(row.method)) { if (!found.some(item => item.index === index)) found.push({ index, row, line: row, lineIndex: index }); continue; }
    let at = index, hops = 0;
    while (rows[at].redirectedFrom && hops < 8) {
      const from = rows[at].redirectedFrom;
      let priorIndex = -1;
      for (let candidateIndex = at - 1; candidateIndex >= 0; candidateIndex -= 1) if (safeUrl(rows[candidateIndex].url) === from) { priorIndex = candidateIndex; break; }
      if (priorIndex < 0) break;
      at = priorIndex; hops += 1;
      if (MUTATING.has(rows[at].method)) break;
    }
    if (at !== index && MUTATING.has(rows[at].method) && !found.some(item => item.index === at)) found.push({ index: at, row: rows[at], line: row, lineIndex: index });
  }
  return found;
}
function commitFor(rows) { return commitsFor(rows)[0] ?? null; }
/**
 * Draft one action from the recorder's task rows. `requests` must already be ordered by event time.
 * The output intentionally contains paths, names, types and hashes only; no caller value is copied.
 */
export function draftMappedTask({ site, loginKey = null, action = 'action', requests = [], signIn = {} } = {}) {
  if (typeof site !== 'string' || !site || !Array.isArray(requests) || requests.length > 96) return { ok: false, reason: 'invalid_trace' };
  const rows = requests.map(requestMetadata).filter(row => row && row.background !== true);
  const found = commitFor(rows);
  const unknowns = [];
  if (!found) unknowns.push('no_observed_commit');
  const commitIndex = found?.index ?? -1;
  const commit = found?.row ?? null;
  const sent = commit?.body?.fields ?? [];
  for (const field of sent) {
    if (field.source === 'input' && field.ambiguous) unknowns.push('input_names_ambiguous');
    else if (field.source === 'input' && !SAFE_NAME.test(field.input ?? '')) unknowns.push('input_field_unnamed');
    else if (field.source && !['input', 'hidden_form'].includes(field.source)) unknowns.push('field_source_not_observed');
    else if (!field.source) unknowns.push('field_source_not_observed');
  }
  if (commit && !commit.form?.address) unknowns.push('form_page_not_observed');
  if (commit?.body?.kind && !['form', 'json'].includes(commit.body.kind)) unknowns.push('body_kind_not_replayable');
  if (commit?.body?.file === true) unknowns.push('file_upload_not_replayable');
  if (sent.some(field => /csrf|token|session/iu.test(field.name) && field.source !== 'hidden_form' && field.source !== 'input')) unknowns.push('token_source_not_observed');
  if (commit && !found.line.confirmationText) unknowns.push('no_confirmation_line');
  const inputs = [...new Map(sent.filter(field => field.source === 'input' && !field.secret && !field.ambiguous).map(field => [field.input, { name: field.input, type: field.type, ...(field.label ? { label: field.label } : {}) }])).values()];
  // A task on one record (a row among rows: the page has twin forms, or the record's value stands in the page's text
  // or came from an earlier answer) is ready only if the record is an input and appears in the proof.
  const record = commit?.form?.record ?? null, twins = commit?.form?.twins ?? 0;
  const recordInput = record && !record.ambiguous ? { name: record.name, type: 'string', label: 'the row this task acts on' } : null;
  if (record?.ambiguous === true) unknowns.push('record_ambiguous');
  if (recordInput && inputs.some(field => field.name === recordInput.name)) unknowns.push('record_name_taken');
  if (commit && twins > 0 && !recordInput) unknowns.push('acts_on_one_record'); // one twin is already two forms
  if (recordInput && !inputs.some(field => field.name === recordInput.name)) inputs.push(recordInput);
  if (commit && inputs.length === 0) unknowns.push('no_typed_input_in_the_commit');
  const line = found?.line?.confirmationText ?? null;
  // The line must say what was typed: every input the line names is one of the commit's inputs, and at least one is.
  const named = [...new Set([...(line ?? '').matchAll(/\{\{input\.([^}]+)\}\}/gu)].map(match => match[1]))];
  if (line && (named.length === 0 || named.some(name => !inputs.some(field => field.name === name)))) unknowns.push('confirmation_names_no_input_of_the_commit');
  if (recordInput && !named.includes(recordInput.name)) unknowns.push('acts_on_one_record');
  // Half a proof is none: the line names every input of the commit (the record too), or the draft is not ready and says which are missing.
  const missing = inputs.filter(field => !named.includes(field.name)).map(field => field.name);
  if (line && missing.length > 0) unknowns.push('confirmation_misses_inputs');
  const steps = rows.map((row, index) => ({ ...row, role: index === commitIndex ? 'commit' : MUTATING.has(row.method) ? 'sends' : 'read' }));
  // The task's name: the caller's word, else the pressed button's own words ('Book' -> book, 'Change seats' -> changeSeats).
  const pressed = commit?.form?.pressed ?? null;
  const pressedName = typeof pressed === 'string' ? pressed.normalize('NFKC').toLowerCase().split(/[^a-z0-9]+/u).filter(Boolean).map((word, index) => index === 0 ? word : word[0].toUpperCase() + word.slice(1)).join('') : '';
  const operationName = SAFE_NAME.test(action ?? '') && action !== 'action' ? action : SAFE_NAME.test(pressedName) ? pressedName : `action_${digest(action)}`;
  // A sign-in the person did that was not seen whole (a code, a choice of account, a captcha, two steps, a password box
  // that is not the vault's): the task cannot sign in by itself, so it is not ready, by name, and never installed to fail.
  if (signIn?.address && !compileSignIn(signIn, secretNameOf)) unknowns.push('sign_in_not_learned');
  const map = unknowns.length ? null : compileDraftMap({ site, operationName, inputs, commit, line, signIn, record: recordInput ? { ...recordInput, source: record.source, segment: record.segment, pageSegment: record.pageSegment, field: record.field } : null });
  const draft = {
    schema: SCHEMA, site, ...(typeof loginKey === 'string' ? { loginKey } : {}), operation: operationName,
    state: unknowns.length ? 'observed' : 'ready', notReadyBecause: unknowns, inputs, steps,
    ...(commit ? { commit: steps[commitIndex].name, commitForm: commit.form } : { commit: null }),
    ...(line ? { confirmation: { step: found.line.name, text: line, inputs: named, ...(missing.length > 0 ? { missing } : {}), ...(Array.isArray(found.line.confirmationDropped) && found.line.confirmationDropped.length > 0 ? { leftOut: found.line.confirmationDropped } : {}) } } : {}),
    ...(commit?.status ? { commitStatus: commit.status } : {}),
    ...(signIn?.address ? { signInPage: safeUrl(signIn.address) } : {}),
    // What the draft knows of the sign-in: learned whole, or not learned by name (the task then needs a sign-in of the
    // person's own, or a map that has one, to run without a browser). None seen: nothing said.
    ...(signIn?.address ? (compileSignIn(signIn, secretNameOf) ? { signIn: { learned: true } } : { signIn: { learned: false, reason: 'sign_in_not_learned', note: 'The sign-in was not learned whole, so this task is kept but not installed: without a browser it could not sign in. A map written by hand, with its own sign-in, can hold the task.' } }) : {}),
    ...(map ? { map } : {}),
    trace: { requestCount: rows.length, traceDigest: digest(rows.map(row => ({ method: row.method, route: row.route, role: row.role }))) },
  };
  return { ok: true, draft };
}
/**
 * Every task of one session, in order: the rows of each task are those from the task before it (exclusive) up to and
 * including the document that confirmed it. A session with no commit at all gives its one not-ready draft.
 */
export function draftMappedTasks(options = {}) {
  const all = Array.isArray(options.requests) ? options.requests : [];
  const kept = all.filter(request => requestMetadata(request) && requestMetadata(request).background !== true);
  const commits = commitsFor(kept.map(requestMetadata));
  if (commits.length <= 1) { const one = draftMappedTask(options); return { ok: one.ok, drafts: one.draft ? [one.draft] : [], reason: one.reason }; }
  // A task's rows: from where the task before ended, through its commit and the documents redirected from it (the page
  // that confirms it). A navigation that follows starts the next task (the form page it reads belongs to that one).
  const meta = kept.map(requestMetadata);
  const drafts = [];
  let from = 0;
  for (const commit of commits) {
    let end = commit.index + 1;
    while (end < meta.length && meta[end].redirectedFrom) end += 1;
    const one = draftMappedTask({ ...options, requests: kept.slice(from, end) });
    if (one.draft) drafts.push(one.draft);
    from = Math.max(from, end);
  }
  return { ok: true, drafts };
}
// The map is the task alone. A sign-in is not drafted: the trace of a booking holds no account read to prove a
// session with, and the schema (rightly) refuses a browser sign-in without one. The person's own map of the site
// carries the sign-in; installing the draft into it adds the task (apc site add-draft).
// The record's place in an address: that path segment becomes the record's input.
const withRecord = (url, record, key = 'segment') => {
  if (!record || !Number.isInteger(record[key])) return url;
  const [base, query] = url.split('?'), originEnd = base.indexOf('/', base.indexOf('//') + 2), segments = base.slice(originEnd).split('/').filter(Boolean);
  if (!segments[record[key]]) return url;
  segments[record[key]] = `{{input.${record.name}}}`; // cut as text: a URL object would encode the braces
  return `${base.slice(0, originEnd)}/${segments.join('/')}${query === undefined ? '' : `?${query}`}`;
};
// The sign-in the person did, learned as the map's own when it was seen whole: the page with its hidden fields, the POST
// with the login's two fields by name (never a value), and where it landed as its proof. A task learned on a site that has
// no map of the person's own must sign in by itself to run without a browser. Not seen whole: nothing is invented.
// A hidden field is a secret under a plain name: its own when that is one, else a name made of its digest (`__token` is the engine's own kind of name).
const secretNameOf = name => SAFE_NAME.test(name) ? name : `hidden_${digest(name).slice(0, 8)}`;
function compileSignIn(signIn, secretNameOf) {
  if (!(signIn?.post?.whole === true) || typeof signIn.address !== 'string' || typeof signIn.post.url !== 'string' || typeof signIn.landing?.url !== 'string') return null;
  const fields = signIn.post.fields, hidden = fields.filter(field => field.source === 'hidden_form').map(field => field.name);
  const form = Object.fromEntries([...fields.filter(field => field.source !== 'hidden_form').map(field => [field.name, field.login === 'password' ? '{{login.password}}' : '{{login.username}}']), ...hidden.map(name => [name, `{{secret.${secretNameOf(name)}}}`])]);
  const page = { name: 'page', request: { method: 'GET', url: signIn.address }, expect: { status: Number.isInteger(signIn.pageStatus) ? signIn.pageStatus : 200 },
    ...(hidden.length > 0 ? { extract: Object.fromEntries(hidden.map(name => [secretNameOf(name), { from: 'html', input: name, secret: true, action: signIn.post.url, ...(signIn.post.pressed ? { button: signIn.post.pressed } : {}) }])) } : {}) };
  const password = { name: 'password', request: { method: signIn.post.method, url: signIn.post.url, form }, follow: 3, expect: { status: signIn.landing.status, url: { path: new URL(signIn.landing.url).pathname } } };
  return { steps: [page, password], origin: new URL(signIn.post.url).origin, pagePath: new URL(signIn.address).pathname };
}
function compileDraftMap({ site, operationName, inputs, commit, line, signIn = {}, record = null }) {
  // A hidden field that carries the record is the record's input, not a secret.
  const isRecord = field => record?.source === 'hidden' && record.field === field.name;
  const sent = Object.fromEntries(commit.body.fields.filter(field => !field.secret).map(field => [field.name, field.source === 'hidden_form' && !isRecord(field) ? `{{secret.${secretNameOf(field.name)}}}` : `{{input.${isRecord(field) ? record.name : field.input}}}`]));
  const url = withRecord(commit.route, record);
  const request = commit.body.kind === 'json' ? { method: commit.method, url, json: sent } : { method: commit.method, url, form: sent };
  const hidden = commit.form.fields.filter(field => field.kind === 'hidden' && !isRecord(field)).map(field => field.name);
  // The hidden fields come from the form that was pressed, found by its address and its button, never from the first
  // form on the page: a page with a form per row has a token per form.
  const action = withRecord(commit.form.action, record), button = typeof commit.form.pressed === 'string' ? commit.form.pressed : null;
  // A hidden record number makes every row's form post to one address: the record's own field tells them apart.
  const byField = record?.source === 'hidden' && record.field ? { fields: { [record.field]: `{{input.${record.name}}}` } } : {};
  const formStep = hidden.length > 0 ? { name: 'form', request: { method: 'GET', url: withRecord(commit.form.address, record, 'pageSegment') }, expect: { status: 200 }, extract: Object.fromEntries(hidden.map(name => [secretNameOf(name), { from: 'html', input: name, secret: true, ...(action ? { action } : {}), ...(button ? { button } : {}), ...byField }])) } : null;
  const commitStep = { name: 'commit', request, follow: 3, commit: true, confirm: { answer: { text: line } } };
  const taskOrigins = [commit.form.address, commit.route].filter(Boolean).map(value => new URL(value).origin);
  const learned = compileSignIn(signIn, secretNameOf);
  // The credential goes only to the origin of the form that was pressed, and that origin is one of the draft's. The page a
  // signed-out request is sent to is the page the person signed in on: that is what the trace knows, and it is said only
  // with a learned sign-in. A sign-in not seen whole (a code, a choice of account, a captcha, two steps, a password box
  // that is not the vault's): nothing is invented, and the draft says so by name.
  const origins = [...new Set([...taskOrigins, ...(learned ? [learned.origin, new URL(signIn.address).origin] : [])])];
  return { schema: 'apc-mapped-site.v1', site, origins, limits: { timeoutMs: 30_000 },
    ...(learned ? { credential: { origins: [learned.origin] }, signIn: { steps: learned.steps }, session: { loginRequired: [{ url: { path: learned.pagePath } }] } } : {}),
    operations: { [operationName]: { kind: 'write', input: Object.fromEntries(inputs.map(field => [field.name, { type: field.type, ...(field.label ? { description: field.label } : {}) }])), steps: [formStep, commitStep].filter(Boolean) } } };
}
export { SCHEMA as AUTO_MAP_TASK_SCHEMA };
