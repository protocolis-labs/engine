// Prove value-free learned candidates from later browser sessions. Browser
// answers and plain answers live only for this call. Candidate proof is provisional
// and fail-closed: proving drafts are never runnable or offerable.
import { createHash } from 'node:crypto';

// Each visit is judged by itself: what the browser got and what a plain request gets for the same thing at the same time
// must be equal. Two visits are never compared with each other: another word, another day, another list. Two visits that
// agree, with different inputs where the read has one, make a read runnable. Kept: session, yes or no, digest of the input.
const AGREE = 2, DIFFER = 2, KEEP = 8;
const READ_METHODS = new Set(['GET', 'HEAD']);
const stable = value => Array.isArray(value) ? `[${value.map(stable).join(',')}]`
  : value && typeof value === 'object' ? `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${stable(value[key])}`).join(',')}}`
    : JSON.stringify(value);
const digest = value => createHash('sha256').update(stable(value)).digest('hex').slice(0, 32);
const pathValue = (value, path) => `${path ?? ''}`.split('.').filter(Boolean).reduce((current, key) => current === undefined || current === null ? undefined : current[key], value);
// Something a person could read: a text or a number somewhere. Only true, false and null say that a thing was done.
export const usefulShape = shape => {
  if (!shape || typeof shape !== 'object') return null;
  if (shape.kind === 'array') return shape.item === null ? null : usefulShape(shape.item);
  if (shape.kind === 'object') {
    const fields = Object.values(shape.fields ?? {});
    if (fields.length === 0) return null;
    const values = fields.map(field => usefulShape(field?.shape));
    return values.some(value => value === true) ? true : values.some(value => value === null) ? null : false;
  }
  const types = Array.isArray(shape.types) ? shape.types : [];
  return types.length === 0 ? null : types.some(type => !['boolean', 'null'].includes(type));
};
const operationRequest = operation => operation?.request ?? {};
const matchesRequest = (request, operation, run = {}) => {
  const expected = operationRequest(operation);
  if (`${request?.method ?? ''}`.toUpperCase() !== `${expected.method ?? ''}`.toUpperCase()) return false;
  try {
    const actual = new URL(request.url), target = new URL(expected.url);
    if (actual.origin !== target.origin || actual.pathname !== target.pathname) return false;
    for (const [name, expectedValue] of Object.entries(expected.query ?? {})) {
      const values = actual.searchParams.getAll(name), templates = Array.isArray(expectedValue) ? expectedValue : [expectedValue];
      for (let index = 0; index < templates.length; index += 1) {
        const template = `${templates[index]}`, value = values[index];
        if (value === undefined) return false;
        const input = /^\{\{input\.([^}]+)\}\}$/u.exec(template);
        if (input && value !== `${run.input?.[input[1]] ?? ''}`) return false;
        if (!input && !/^\{\{(?:binding|browser)\./u.test(template) && value !== template) return false;
      }
    }
    // The page's own headers tell two reads of one address apart; one that this request did not send is another read.
    for (const [name, value] of Object.entries(expected.headers ?? {})) {
      const sent = Object.entries(request.headers ?? {}).find(([key]) => key.toLowerCase() === name.toLowerCase())?.[1];
      if (sent === undefined || (!/\{\{/u.test(`${value}`) && `${sent}` !== `${value}`)) return false;
    }
    return true;
  } catch { return false; }
};
const resultFor = (request, operation) => {
  const value = request?.response?.jsonShape;
  return operation?.result?.select ? pathValue(value, operation.result.select.replace(/^\$\.?/u, '')) : value;
};
// The last one: it is nearest in time to the plain request that is compared with it.
const candidateAnswer = (run, operation, shape) => {
  const request = run?.requests?.findLast(item => {
    if (!matchesRequest(item, operation, run)) return false;
    const value = item.response?.jsonShape;
    return !shape || shape.kind !== 'object' || (value && typeof value === 'object' && Object.keys(shape.fields ?? {}).every(key => Object.hasOwn(value, key)));
  });
  return request ? { request, result: resultFor(request, operation) } : undefined;
};

export async function proveAutoMapCandidates({ mapper, runtime, site, login, run, cookies = [], limit = 4 } = {}) {
  if (!mapper || typeof mapper.candidates !== 'function' || typeof mapper.transition !== 'function' || typeof mapper.prove !== 'function') return { ok: false, reason: 'mapper_unavailable' };
  if (!runtime || typeof runtime.runProvisionalDraft !== 'function' || typeof runtime.adopt !== 'function') return { ok: false, reason: 'runtime_unavailable' };
  if (!run || typeof site !== 'string' || typeof login !== 'string') return { ok: false, reason: 'proof_input_invalid' };
  const rows = mapper.candidates(site, login), results = [];
  for (const row of rows.slice(0, Math.max(0, Math.min(16, limit)))) {
    const source = row.draft.source, supportName = source.session?.check ?? null;
    const entries = Object.entries(source.operations ?? {}).filter(([name, operation]) => name !== supportName && READ_METHODS.has(`${operation.request?.method ?? ''}`.toUpperCase()) && operation.kind !== 'write');
    const entry = entries.find(([, operation]) => run.requests?.some(request => matchesRequest(request, operation, run)));
    if (!entry) continue;
    const [name, operation] = entry, storedShape = row.draft.evidence?.answerShapes?.[name] ?? row.draft.evidence?.answerShape;
    const shapeVerdict = usefulShape(storedShape);
    if (shapeVerdict !== true) {
      results.push({ file: row.file, state: row.draft.state, reason: shapeVerdict === false ? 'effect_like_answer' : 'answer_shape_unknown' });
      continue;
    }
    const seen = candidateAnswer(run, operation, storedShape);
    if (seen === undefined || seen.result === undefined) continue;
    const inputs = Object.fromEntries(Object.entries(run.input ?? {}).filter(([key]) => Object.hasOwn(operation.input ?? {}, key)));
    const sessionId = typeof run.sessionId === 'string' && run.sessionId ? run.sessionId : `session-${Date.now()}`;
    const prior = (Array.isArray(row.draft.proof?.observations) ? row.draft.proof.observations : []).filter(item => typeof item?.sessionId === 'string' && item.sessionId !== sessionId);
    const note = (state, reason, observation = null) => {
      const observations = (observation ? [...prior, { sessionId, ...observation }] : prior).slice(-KEEP);
      const moved = mapper.transition(row.file, state, { proof: { ok: state === 'runnable', reason, observations } });
      results.push({ file: row.file, name, state: moved.state ?? state, ...(reason ? { reason } : {}) });
    };
    let proving = false;
    try {
      mapper.transition(row.file, 'proving', { proof: { ok: false, reason: 'proving' } }); proving = true;
      const ask = () => runtime.runProvisionalDraft(row.file, name, inputs, { login, cookies, rawResult: true });
      let plain = await ask();
      if (plain?.outcome === 'ok' && stable(plain.result) !== stable(seen.result)) plain = await ask(); // it may have changed in between
      if (plain?.outcome !== 'ok') { note('candidate', plain?.reason ?? plain?.outcome ?? 'plain_refused'); proving = false; continue; }
      if (stable(plain.result) !== stable(seen.result)) {
        note(prior.filter(item => item.agreed === false).length + 1 >= DIFFER ? 'stale' : 'candidate', 'answers_differ', { agreed: false }); proving = false; continue;
      }
      const visit = mapper.check(row.file, { ...run, requests: [seen.request], browserResults: { [name]: seen.result }, plainResults: { [name]: plain.result } });
      if (!visit.ok) { note('candidate', visit.reason ?? 'visit_refused'); proving = false; continue; }
      const hasInput = Object.keys(operation.input ?? {}).length > 0, inputDigest = digest(inputs);
      const agreed = [...prior.filter(item => item.agreed === true), { sessionId, agreed: true, inputDigest }];
      const enough = agreed.length >= AGREE && (!hasInput || new Set(agreed.map(item => item.inputDigest)).size >= AGREE);
      if (enough) {
        // Keep the draft proving until the session is adopted. A crash in this window recovers as a candidate, never as an offerable runnable read.
        const adopted = await runtime.adopt(site, { login, cookies }).catch(error => ({ outcome: 'refused', reason: error?.reason ?? error?.code ?? 'adopt_failed' }));
        if (adopted?.outcome && !['signed_in', 'ok'].includes(adopted.outcome)) {
          note('candidate', `session_not_kept_${adopted.reason ?? adopted.outcome}`); proving = false; continue;
        }
      }
      note(enough ? 'runnable' : 'candidate', enough ? null : agreed.length < AGREE ? 'awaiting_second_session' : 'awaiting_other_input', { agreed: true, inputDigest }); proving = false;
    } catch {
      if (proving) { try { note('candidate', 'proof_interrupted'); } catch { /* proving is never offered; candidates() takes it back */ } }
    }
  }
  return { ok: true, site, login, attempted: results.length, results, runnable: results.filter(item => item.state === 'runnable').length };
}
