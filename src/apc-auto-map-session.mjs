// Session-program seam: turns the recorder's in-memory request records into the
// mapper's transient run shape. It never writes a run object and never returns
// request addresses or values to a caller-facing response.
export function collectAutoMapRun({ mapper, recorder, site, login, sessionId = null, input = {}, sessionCheck = null, secretSources = [], signedIn = false, accountKey = null } = {}) {
  if (!mapper || typeof mapper.recordRun !== 'function') return { ok: false, reason: 'mapper_unavailable' };
  if (!recorder || typeof recorder.snapshot !== 'function') return { ok: false, reason: 'recorder_unavailable' };
  if (typeof site !== 'string' || typeof login !== 'string' || !login) return { ok: false, reason: 'login_unknown' };
  if (typeof recorder.enabled === 'function' && recorder.enabled() !== true) return { ok: true, reason: 'off' };
  try {
    const source = typeof recorder.snapshotForMapper === 'function' ? recorder.snapshotForMapper() : recorder.snapshot();
    const inputs = { ...input };
    for (const row of source) Object.assign(inputs, row.inputHints ?? {});
    const accountRow = source.find(row => row.body?.shape && typeof row.body.shape === 'object' && !Array.isArray(row.body.shape) && Object.hasOwn(row.body.shape, 'account'));
    const accountValue = accountRow?.body?.shape?.account?.slug ?? accountRow?.body?.shape?.account?.user ?? accountRow?.body?.shape?.account ?? null;
    const accountShape = accountRow?.body?.shape?.account;
    const accountPath = accountShape && typeof accountShape === 'object' ? ['slug', 'user'].filter(key => Object.hasOwn(accountShape, key)).map(key => `account.${key}`)[0] ?? 'account' : 'account';
    const checkOperation = accountRow ? { input: {}, request: { method: accountRow.method, url: accountRow.url }, expect: { status: accountRow.body?.status ?? 200 }, result: { as: 'json' } } : null;
    const requests = source.filter(row => row.decision === null && typeof row.url === 'string').map(row => ({
      method: row.method, url: row.url, startedAt: row.startedAt, cause: row.initiator === 'page_load' ? 'page_load' : row.actSerial ? 'act' : 'page_read', shown: row.body?.shown !== false, seen: row.body?.shown === true,
      ...(row.form ? { form: row.form } : {}), ...(row.bodyMeta ? { bodyMeta: row.bodyMeta } : {}), ...(row.redirectedFrom ? { redirectedFrom: row.redirectedFrom } : {}), ...(row.body?.confirmationText ? { confirmationText: row.body.confirmationText } : {}), ...(row.body?.taskEvidence ? { taskEvidence: row.body.taskEvidence } : {}),
      headers: Object.fromEntries(Object.entries(row.headers ?? {}).filter(([name]) => !/^(?:cookie|authorization|proxy-authorization|x-csrf|.*token.*)$/iu.test(name)).map(([name, value]) => [name, value]).concat(Object.entries(row.provenance ?? {}).filter(([name, source]) => source?.kind === 'captured' && /token|authorization|cookie|csrf/iu.test(name)).map(([name, source]) => [name, { value: `{{secret.${source.name}}}`, source: { kind: 'captured', name: source.name } }]))), headerSources: Object.fromEntries(Object.entries(row.provenance ?? {}).filter(([name, source]) => source?.kind === 'captured' && /token|authorization|cookie|csrf/iu.test(name)).map(([name, source]) => [name, source])), response: { status: row.body?.status ?? 200, contentType: row.body?.contentType ?? 'application/json', ...(row.body?.shape ? { jsonShape: row.body.shape } : {}) },
    }));
    const discoveredCheck = sessionCheck ?? (checkOperation ? { bindingName: 'account', accountPath, operation: checkOperation } : null);
    const capturedNames = new Set(source.flatMap(row => Object.values(row.provenance ?? {}).filter(item => item?.kind === 'captured').map(item => item.name)).filter(Boolean));
    const discoveredSecrets = source.flatMap(row => {
      const shape = row.body?.shape;
      if (!shape || typeof shape !== 'object' || Array.isArray(shape)) return [];
      return Object.keys(shape).filter(name => capturedNames.has(name === 'token' ? 'accessToken' : name) && /token|secret|key/iu.test(name)).map(name => ({ name: name === 'token' ? 'accessToken' : name, path: name, request: { method: row.method, url: row.url }, expect: { status: row.body?.status ?? 200 } }));
    });
    const resolvedSecrets = [...new Map([...secretSources, ...discoveredSecrets].map(item => [item.name, item])).values()];
    const run = { site, login, ...(sessionId ? { sessionId } : {}), input: inputs, requests, ...(discoveredCheck ? { sessionCheck: discoveredCheck } : {}), secretSources: resolvedSecrets, signedIn: signedIn || Boolean(login), ...(accountKey || accountValue ? { accountKey: accountValue !== null && accountValue !== undefined ? String(accountValue) : accountKey } : {}) };
    // The task's rows ride beside the read mapper's run: sending requests included, sign-in rows left out by the recorder.
    const taskRequests = typeof recorder.snapshotForTask === 'function' ? recorder.snapshotForTask() : [];
    return { ...mapper.recordRun(run), run, taskRequests };
  } catch { return { ok: false, reason: 'recorder_join_failed' }; }
}
