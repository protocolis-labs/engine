import { historyActionWords, historyAgentWords, historyIsSessionBoundary, historyReasonWords, historyResultWords, historyRecordWarnings } from './pure/history-display.mjs';
export { historyIsSessionBoundary };

// Shared, presentation-only helpers for the 1.0.20 History screens.
// The real reader is loaded lazily from apc-history.mjs. Keeping the first
// screen usable with these local rows lets the two surfaces be photographed
// before row A lands; no journal or history file is read here.

export const HISTORY_RESULTS = Object.freeze(['all', 'confirmed', 'done', 'unclear', 'failed', 'refused', 'held']);

const safe = value => String(value ?? '').replace(/[\x00-\x1f\x7f]/gu, ' ').trim();
export const historyDate = row => {
  const at = Date.parse(row?.at);
  if (!Number.isFinite(at)) return 'unknown date';
  const date = new Date(at);
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`;
};
export const historyTime = row => {
  const at = Date.parse(row?.at);
  return Number.isFinite(at) ? new Date(at).toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' }) : 'unknown time';
};
export const historySite = row => safe(row?.site || '');
export const historySiteDisplay = row => row?.site ? historySite(row) : '';
export const historyAgent = row => historyAgentWords(row) || 'not declared';
export const historySession = row => safe(row?.session?.label || row?.session?.id || 'unknown session');
export const historyResultText = result => historyResultWords(result);
export const historyResultDetail = result => ({
  confirmed: 'Yes, it worked', done: 'Yes, it was done', unclear: 'Could not be confirmed',
  failed: 'No, it did not work', refused: 'No, it was refused', held: 'No, it was stopped before it happened',
}[result] ?? 'No result recorded');
export const historyActionText = row => historyActionWords(row);
export const historyChangedText = row => Array.isArray(row?.changed) && row.changed.length ? row.changed.join(', ') : 'nothing';
export const historyReasonText = row => historyReasonWords(row) || 'no additional reason recorded';
export const historyState = result => {
  const files = result?.files ?? [];
  if ((result?.gaps ?? []).length || files.some(file => ['unfinished', 'missing', 'gap'].includes(file?.state))) return 'gap';
  if (files.some(file => file?.state === 'edited') || result?.state === 'edited') return 'edited';
  return 'whole';
};
export const historyStateSentence = (state, record = null) => {
  const warning = historyRecordWarnings(record)[0];
  return warning ?? ({
    whole: 'No edits found in this record.',
    edited: 'The record has edited lines that need review.',
    gap: 'A file or row is missing or unfinished; the record has a gap.',
  }[state] ?? 'The state of this history record is not known.');
};
export { historyRecordWarnings };

export function filterHistory(rows, { site = '', agent = '', date = '', result = 'all', writes = false } = {}) {
  const siteTerm = safe(site).toLowerCase(), agentTerm = safe(agent).toLowerCase();
  return (Array.isArray(rows) ? rows : []).filter(row => {
    if (siteTerm && !historySite(row).toLowerCase().includes(siteTerm)) return false;
    if (agentTerm && !historyAgent(row).toLowerCase().includes(agentTerm)) return false;
    if (date && historyDate(row) !== date) return false;
    if (result !== 'all' && row?.result !== result) return false;
    if (writes && row?.write !== true) return false;
    return row?.action !== 'history.opened';
  }).sort((a, b) => (Date.parse(b?.at) || 0) - (Date.parse(a?.at) || 0));
}

export function historyDetailLines(row) {
  if (!row) return ['No action selected.'];
  const changed = Array.isArray(row.changed) && row.changed.length ? row.changed.join(', ') : row.result === 'unclear' || (row.phase === 'started' && row.result == null) ? 'Not known' : 'Nothing';
  const lines = [
    `${historyTime(row)} · ${historyDate(row)}`,
    ...(historyIsSessionBoundary(row) ? [] : [`Did it work: ${historyResultDetail(row.result)}`]),
    ...(historySiteDisplay(row) ? [`Site: ${historySiteDisplay(row)}${row.path ? ` · ${safe(row.path)}` : ''}`] : []),
    `Session: ${historySession(row)}`,
    ...(historyAgentWords(row) ? [`Agent: ${historyAgentWords(row)}`] : []),
    `What it changed: ${changed}`,
  ];
  if (row.phase === 'started' && row.result == null) lines.push('It started, but no result is known.');
  else if (row.phase === 'ended' && row.result !== 'unclear') lines.push('It finished.');
  if (Array.isArray(row.fields) && row.fields.length) lines.push(`Fields named: ${row.fields.join(', ')}`);
  if (row.approval) lines.push(`Approval: ${safe(row.approval.kind)} · ${safe(row.approval.answer ?? 'no_answer')}`);
  if (row.reason) lines.push(`Reason: ${historyReasonText(row)}`);
  return lines;
}

function normaliseResult(value) {
  if (Array.isArray(value)) return { rows: value, files: [], gaps: [], state: 'whole' };
  if (!value || typeof value !== 'object') return { rows: [], files: [], gaps: [], state: 'gap', unavailable: true };
  return { ...value, rows: Array.isArray(value.rows) ? value.rows : [], files: Array.isArray(value.files) ? value.files : [], gaps: Array.isArray(value.gaps) ? value.gaps : [] };
}

export async function loadHistory(filters = {}, reader = null) {
  try {
    const source = reader ?? (await import('./apc-history.mjs')).readHistory;
    if (typeof source === 'function') return normaliseResult(await source(filters));
  } catch {
    // Row A is deliberately allowed to land after the first UI pass. The local
    // sample is a visual fixture, never a claim that a real record exists.
  }
  return { rows: [], files: [], gaps: [], state: 'gap', unavailable: true };
}
