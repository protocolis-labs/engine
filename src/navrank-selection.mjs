import { performance } from 'node:perf_hooks';
import { TASK_LINKS_V1, taskLinkWords } from './pure/task-links.mjs';

export const NAVRANK_MODES = Object.freeze(['off', 'model2vec']);
export const NAVRANK_LIMITS = Object.freeze({ candidates: 32, taskChars: 256, labelChars: 160 });

// This is a compute shortlist, not a new page read or permission filter.
// The selected owner-local scorer uses this ordering. Exact lexical matches first,
// then existing affordances, then other main-content and page links. Original
// row identities are retained even when equal labels occur in different frames.
export function navigationRankPool(baseline, candidates, text) {
  const words = new Set(taskLinkWords(text));
  const existing = new Set(baseline.map(row => row.id));
  return candidates.filter(row => row.visible && row.link.foreground !== true
    && typeof row.link.phrase === 'string' && row.link.phrase.trim()).map((row, index) => ({
      row, index, overlap: taskLinkWords(row.link.phrase).filter(word => words.has(word)).length,
      existing: existing.has(row.id), main: row.link.region === 'main',
    })).sort((a, b) => b.overlap - a.overlap || Number(b.existing) - Number(a.existing)
      || Number(b.main) - Number(a.main) || a.index - b.index)
    .slice(0, NAVRANK_LIMITS.candidates).map(({ row }) => row);
}

export function selectNavigationLinks(baseline, candidates, ranked) {
  const available = new Map(candidates.map(row => [row.id, row]));
  const promoted = ranked.map(item => available.get(item.id)).filter(row => row?.visible
    && row.link.foreground !== true).slice(0, TASK_LINKS_V1.promoted);
  if (!promoted.length) return null;
  const foreground = baseline.filter(row => row.link.foreground === true);
  const slots = Math.max(0, TASK_LINKS_V1.compact - Math.min(foreground.length, TASK_LINKS_V1.compact));
  const ordinary = [], seen = new Set();
  for (const row of [...promoted, ...baseline.filter(row => row.link.foreground !== true)]) {
    if (ordinary.length >= slots) break;
    if (!seen.has(row.id)) { seen.add(row.id); ordinary.push(row); }
  }
  return [...foreground, ...ordinary];
}

let runtime, activeScore = null;
const defaultScore = async (...args) => {
  if (!runtime) {
    const pending = import('./navrank-runtime.mjs'); runtime = pending;
    pending.catch(() => { if (runtime === pending) runtime = null; });
  }
  return (await runtime).scoreNavigationLinks(...args);
};
export async function rankNavigationCandidates({ mode, text, baseline, candidates, score = defaultScore, timeoutMs = 1000, view = 'compact' }) {
  const start = performance.now();
  const cpuStart = process.cpuUsage(), rssBeforeBytes = process.memoryUsage.rss();
  const resources = () => {
    const cpu = process.cpuUsage(cpuStart);
    return { processCpuUserMs: cpu.user / 1000, processCpuSystemMs: cpu.system / 1000,
      rssBeforeBytes, rssAfterBytes: process.memoryUsage.rss() };
  };
  if (!NAVRANK_MODES.includes(mode) || mode === 'off' || typeof text !== 'string' || !text.trim())
    return { ranked: null, evidence: { mode, state: mode === 'off' ? 'disabled' : typeof text !== 'string' || !text.trim() ? 'taskless' : 'unavailable', candidateCount: candidates.length, scoredCount: 0 } };
  if (!candidates.length) return { ranked: null, evidence: { mode, state: 'empty', candidateCount: 0, scoredCount: 0 } };
  if (Number.isFinite(timeoutMs) && timeoutMs <= 0)
    return { ranked: null, evidence: { mode, state: 'deadline', candidateCount: candidates.length, scoredCount: 0 } };
  // Empty/stop-word tasks do not start model work. Missing lexical overlap
  // cannot establish semantic irrelevance; full views keep compact eligibility.
  const words = new Set(taskLinkWords(text));
  if (!words.size)
    return { ranked: null, evidence: { mode, state: 'irrelevant', candidateCount: candidates.length, scoredCount: 0 } };
  const pool = navigationRankPool(baseline, candidates, text);
  if (!pool.length) return { ranked: null, evidence: { mode, state: 'empty', candidateCount: candidates.length, scoredCount: 0 } };
  if (activeScore) return { ranked: null, evidence: { mode, state: 'busy', candidateCount: candidates.length, scoredCount: 0 } };
  let timer;
  try {
    const pending = Promise.resolve().then(() => score(mode, Array.from(text).slice(0, NAVRANK_LIMITS.taskChars).join(''),
      pool.map(row => Array.from(row.link.phrase).slice(0, NAVRANK_LIMITS.labelChars).join(''))));
    activeScore = pending;
    // Timed-out work is not restarted in parallel. Its eventual success or
    // rejection is consumed, and it can never mutate a delivered projection.
    const release = () => { if (activeScore === pending) activeScore = null; };
    pending.then(release, release);
    const result = await Promise.race([pending, new Promise((_, reject) => {
      timer = setTimeout(() => reject(Object.assign(new Error('ranking timeout'), { navrankTimeout: true })),
        Math.max(0, Math.min(1000, Number.isFinite(timeoutMs) ? timeoutMs : 1000)));
    })]);
    if (performance.now() - start >= Math.min(1000, Number.isFinite(timeoutMs) ? timeoutMs : 1000))
      return { ranked: null, evidence: { mode, state: 'overbudget', candidateCount: candidates.length,
        scoredCount: pool.length, cold: result?.cold === true, loadMs: result?.loadMs ?? null,
        runtimeMs: result?.elapsedMs ?? null, ...resources(), elapsedMs: performance.now() - start } };
    if (!Array.isArray(result?.scores) || result.scores.length !== pool.length || result.scores.some(x => !Number.isFinite(x)))
      throw new TypeError('invalid rank scores');
    const ranked = pool.map((row, index) => ({ id: row.id, score: result.scores[index], index }))
      .sort((a, b) => b.score - a.score || a.index - b.index);
    return { ranked, evidence: { mode, state: 'scored', model: result.model, revision: result.revision,
      candidateCount: candidates.length, scoredCount: pool.length, cold: result.cold === true,
      loadMs: Number.isFinite(result.loadMs) ? result.loadMs : null,
      runtimeMs: Number.isFinite(result.elapsedMs) ? result.elapsedMs : null,
      ...resources(),
      elapsedMs: performance.now() - start } };
  } catch (error) {
    // No exception/page text is put in telemetry; an unavailable component
    // falls back to the current selector, never suppresses the page response.
    return { ranked: null, evidence: { mode, state: error?.navrankTimeout ? 'timeout' : 'unavailable', candidateCount: candidates.length,
      scoredCount: 0, ...resources(), elapsedMs: performance.now() - start } };
  } finally { clearTimeout(timer); }
}

// Full/count navigation is a permutation of exactly the existing delivered
// membership. Unwitnessed/unsafe members stay ordinary; no hidden row is added.
export function selectFullNavigationLinks(baseline, candidates, ranked, text = '') {
  const members = new Set(baseline.map(row => row.id));
  const allowed = new Map(candidates.filter(row => members.has(row.id) && row.visible
    && row.link.foreground !== true).map(row => [row.id, row]));
  const words = new Set(taskLinkWords(text));
  const order = ranked ?? baseline.filter(row => allowed.has(row.id)
    && taskLinkWords(row.link.phrase).some(word => words.has(word))).map(row => ({ id: row.id }));
  const promoted = [...new Set(order.map(row => row.id))].filter(id => allowed.has(id));
  if (!promoted.length) return null;
  const priority = new Map(promoted.map((id, rank) => [id, rank]));
  return baseline.map((row, at) => ({ row, at })).sort((a, b) =>
    Number(b.row.link.foreground === true) - Number(a.row.link.foreground === true)
    || (priority.get(a.row.id) ?? Infinity) - (priority.get(b.row.id) ?? Infinity) || a.at - b.at).map(({ row }) => row);
}
