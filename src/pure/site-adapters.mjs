// Person-facing inventory, not an execution or discovery path. The host supplies
// one scoped checklist per origin, independently of what happened to succeed.
// Only an exact method reference links a recording and a signed operation.
const operationKey = ref => typeof ref?.operationId === 'string' && /^[A-Za-z][A-Za-z0-9_]{0,47}$/u.test(ref.operationId)
  && Number.isSafeInteger(ref.revision) && ref.revision > 0 && typeof ref.operationSha256 === 'string'
  && /^[a-f0-9]{64}$/u.test(ref.operationSha256) ? `${ref.operationId}:${ref.revision}:${ref.operationSha256}` : null;
const label = name => typeof name === 'string' && name.length <= 120 && name.trim() === name && name.length > 0
  && !/[\p{Cc}\p{Cf}]/u.test(name);
function validOrigin(value) {
  try { const u = new URL(value); return ['http:', 'https:'].includes(u.protocol) && u.origin === value; }
  catch { return false; }
}

// A missing or inconsistent checklist must not silently shrink the denominator.
function checklist(tasks) {
  if (!Array.isArray(tasks) || !tasks.length) return null;
  const names = new Set(), operations = new Set(), procedures = new Set();
  for (const task of tasks) {
    if (!label(task?.name) || names.has(task.name)) return null;
    names.add(task.name);
    if (task.api !== undefined) {
      const key = operationKey(task.api);
      if (!key || operations.has(key)) return null;
      operations.add(key);
    }
    if (task.replay !== undefined) {
      if (!label(task.replay) || !/^[^:]+:recipe-[a-f0-9]{24}$/u.test(task.replay) || procedures.has(task.replay)) return null;
      procedures.add(task.replay);
    }
  }
  return tasks;
}

function replayMethod(row, enabled) {
  const name = label(row.name) ? row.name : 'Recorded procedure';
  if (!enabled) return { name, text: 'Off', available: false };
  if (row.replayable !== true) return { name, text: row.refusal === 'stale' ? 'Stale' : 'Unavailable', available: false };
  if (row.replayExtent === 'opening') return { name, text: 'Opening only', available: false };
  if (row.replayExtent !== 'full') return { name, text: 'Partial', available: false };
  return { name, text: 'Full · needs start page', available: true };
}

function summarize([origin, site]) {
  const { api, replay, checklist } = site;
  const mapped = [...api.values()].filter(item => item.available).length;
  const full = [...replay.values()].filter(item => item.available).length;
  let both = 0, covered = 0;
  const tasks = (checklist ?? []).map(task => {
    const key = operationKey(task.api), direct = api.get(key), procedure = replay.get(task.replay);
    if (direct?.available && procedure?.available) both++;
    if (direct?.available || procedure?.available) covered++;
    api.delete(key);
    replay.delete(task.replay);
    return { name: task.name, api: direct?.text ?? (task.api ? 'Unavailable' : '—'),
      replay: procedure?.text ?? (task.replay ? 'Unavailable' : '—') };
  });
  const unmatched = [
    ...Array.from(api.values(), item => ({ name: item.name, api: item.text, replay: '—' })),
    ...Array.from(replay.values(), item => ({ name: item.name, api: '—', replay: item.text })),
  ];
  return { id: `adapters:${origin}`, origin, mapped, replay: full, both,
    covered: checklist ? covered : null, total: checklist ? tasks.length : null, tasks, unmatched };
}

export function siteAdapters({ operations = [], procedures = [], siteMemory = [], replayEnabled = false, checklists = [] } = {}) {
  const sites = new Map();
  function site(origin) {
    if (!sites.has(origin)) sites.set(origin, { api: new Map(), replay: new Map() });
    return sites.get(origin);
  }
  // A remembered page establishes a site, not a task or a success.
  for (const row of siteMemory) if (validOrigin(row?.origin)) site(row.origin);
  for (const row of checklists) {
    if (!validOrigin(row?.origin)) continue;
    const entry = site(row.origin);
    entry.checklist = entry.checklist === undefined ? checklist(row.tasks) : null;
  }
  for (const row of operations) {
    const key = operationKey(row);
    if (!key || !validOrigin(row.origin)) continue;
    const api = site(row.origin).api;
    const available = !api.has(key) && row.status === 'direct' && typeof row.relay === 'boolean';
    api.set(key, { name: row.operationId, available, text: (available ? 'Direct' : 'Off') + (row.relay ? ' · Relay' : '') });
  }
  for (const row of procedures) {
    if (!validOrigin(row?.site) || !label(row.id)) continue;
    const replay = site(row.site).replay;
    // A quarantined copy and a current recording can coexist. Don't join an ambiguous ID.
    replay.set(row.id, replay.has(row.id) ? { name: 'Duplicate procedure', available: false, text: 'Unavailable' }
      : replayMethod(row, replayEnabled));
  }
  return [...sites].sort(([a], [b]) => a.localeCompare(b)).map(summarize);
}
