import fs from 'node:fs';
import path from 'node:path';
import { historyActionWords, historyAgentWords, historyIsSessionBoundary, historyReasonWords, historyRecordWords, historyResultWords } from './pure/history-display.mjs';
import { HISTORY_RESULT_VALUES } from './apc-history.mjs';

class HistoryCliError extends Error {
  constructor(message, code = 'usage_error', exitCode = 2) { super(message); this.code = code; this.exitCode = exitCode; }
}
const usage = message => { throw new HistoryCliError(message); };
const SUBCOMMANDS = new Set(['list', 'show', 'export', 'check']);
const FILTERS = new Set(['site', 'agent', 'session', 'since', 'until', 'result', 'writes', 'limit', 'before']);
const EXIT = Object.freeze({ whole: 0, edited: 3, unfinished: 4, missing: 5 });

function valueAfter(argv, index, flag) {
  const value = argv[index + 1];
  if (value === undefined || value.startsWith('--')) usage(`missing value for ${flag}`);
  return value;
}
function parseDate(value, flag) {
  const time = Date.parse(value);
  if (!Number.isFinite(time)) usage(`invalid ${flag}`);
  return value;
}
export function parseHistoryArguments(argv = []) {
  if (argv[0] === '--help' || argv[0] === '-h') return { command: 'help', json: false, force: false, to: null, sessionArg: null };
  const command = argv[0] && !argv[0].startsWith('--') ? argv[0] : 'list';
  if (!SUBCOMMANDS.has(command)) usage(`history requires list, show, export, or check`);
  const options = { command, json: false, force: false, to: null, sessionArg: null };
  const seen = new Set();
  for (let i = command === 'list' && argv[0]?.startsWith('--') ? 0 : 1; i < argv.length; i += 1) {
    const flag = argv[i];
    if (flag === '--json') { if (seen.has(flag)) usage(`duplicate argument: ${flag}`); seen.add(flag); options.json = true; continue; }
    if (flag === '--force') { if (seen.has(flag)) usage(`duplicate argument: ${flag}`); seen.add(flag); options.force = true; continue; }
    if (flag === '--to') { if (options.to !== null) usage('duplicate argument: --to'); options.to = path.resolve(valueAfter(argv, i, flag)); i += 1; continue; }
    if (flag === '--session' && command === 'show') {
      if (options.sessionArg !== null) usage('duplicate argument: --session'); options.sessionArg = valueAfter(argv, i, flag); i += 1; continue;
    }
    if (flag.startsWith('--') && FILTERS.has(flag.slice(2))) {
      const name = flag.slice(2); if (seen.has(flag)) usage(`duplicate argument: ${flag}`); seen.add(flag);
      if (name === 'writes') { options.writes = true; continue; }
      const value = valueAfter(argv, i, flag); i += 1;
      if (name === 'limit') { if (!/^[1-9][0-9]*$/u.test(value)) usage('invalid --limit'); options.limit = Number(value); }
      else if (name === 'since' || name === 'until' || name === 'before') options[name] = parseDate(value, `--${name}`);
      else if (name === 'result') { if (!HISTORY_RESULT_VALUES.includes(value)) usage(`invalid --result; use ${HISTORY_RESULT_VALUES.join(', ')}`); options[name] = value; }
      else options[name] = value;
      continue;
    }
    if (command === 'show' && !flag.startsWith('--') && options.sessionArg === null) { options.sessionArg = flag; continue; }
    usage(`unknown argument: ${flag}`);
  }
  if (command === 'check' && (options.force || options.to !== null || options.limit !== undefined || options.writes !== undefined
    || options.site !== undefined || options.agent !== undefined || options.session !== undefined || options.sessionArg !== null
    || options.since !== undefined || options.until !== undefined || options.result !== undefined || options.before !== undefined)) {
    usage('check does not accept filters, --force, or --limit; it checks every history file');
  }
  if (command === 'export' && options.to === null) usage('export requires --to FILE');
  if (command !== 'export' && options.to !== null) usage(`${command} does not accept --to`);
  if (command !== 'show' && options.sessionArg !== null) usage(`${command} does not accept a session`);
  return options;
}

function escapeHtml(value) { return String(value ?? '').replace(/[&<>"']/gu, ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch])); }
function safeCsv(value) {
  let text = String(value ?? '').replace(/[\u0000-\u001f\u007f]/gu, ' ');
  if (/^[=+\-@]/u.test(text)) text = `'${text}`;
  return `"${text.replaceAll('"', '""')}"`;
}
function rowText(row) {
  const parts = [recordLocalTime(row.at) || '?', historyAgentWords(row), row.site ?? '', historyActionWords(row), historyIsSessionBoundary(row) ? '' : historyResultWords(row.result)];
  return parts.filter(Boolean).join(' | ');
}
function filtersOf(options) {
  const out = {};
  for (const name of ['site', 'agent', 'session', 'since', 'until', 'result', 'writes', 'limit', 'before']) if (options[name] !== undefined) out[name] = options[name];
  return out;
}
async function loadHistory(options, context = {}, allPages = false) {
  const { historyFolder, readHistory, readHistoryAll } = await import('./apc-history.mjs');
  const dir = context.historyRoot ?? historyFolder({ env: context.env });
  const filters = { ...filtersOf(options), ...(options.sessionArg ? { session: options.sessionArg } : {}), siteMatch: 'contains', agentMatch: 'contains', dir };
  return allPages && typeof readHistoryAll === 'function' ? readHistoryAll(filters) : readHistory(filters);
}
async function loadCheck(context = {}) {
  const { historyFolder, checkHistory } = await import('./apc-history.mjs');
  return checkHistory({ dir: context.historyRoot ?? historyFolder({ env: context.env }) });
}
function normalizeRows(result) { return Array.isArray(result?.rows) ? result.rows : []; }
function checkStatus(result) {
  const files = Array.isArray(result?.files) ? result.files : [];
  if (files.some(file => file.state === 'missing') || result?.gaps?.length > 0) return { state: 'missing', exitCode: EXIT.missing };
  if (files.some(file => file.state === 'unfinished')) return { state: 'unfinished', exitCode: EXIT.unfinished };
  if (files.some(file => file.state === 'edited')) return { state: 'edited', exitCode: EXIT.edited };
  return { state: 'whole', exitCode: EXIT.whole };
}
function outputCheck(result, options, write) {
  const status = checkStatus(result);
  if (options.json) write(`${JSON.stringify({ ...result, status: status.state, exitCode: status.exitCode })}\n`);
  else {
    write(`history: ${historyRecordWords(status.state)}\n`);
    for (const file of result.files ?? []) write(`${file.file}: ${historyRecordWords(file.state)}${file.reason ? ` (${file.reason})` : ''}\n`);
    for (const gap of result.gaps ?? []) write(`missing: ${gap.file} (named by ${gap.namedBy})\n`);
  }
  return status.exitCode;
}
function recordFiles(result) { return new Map((result?.files ?? []).map(file => [file.file, file])); }
function recordLocalTime(value) { const at = Date.parse(value); return Number.isFinite(at) ? new Date(at).toLocaleString('en-US') : String(value ?? ''); }
function recordWarning(file) {
  if (!file || file.state === 'whole' || !file.untrusted) return '';
  const count = `${file.untrusted} untrusted line${file.untrusted === 1 ? '' : 's'}`;
  const session = file.session ? ` in session ${file.session}` : '';
  const from = file.from ? ` from ${recordLocalTime(file.from)}` : '';
  return `${count}${session}${from} (${file.file})`;
}
function filterWords(options) {
  const filters = filtersOf(options), words = [];
  if (filters.site) words.push(`site contains ${filters.site}`);
  if (filters.agent) words.push(`agent contains ${filters.agent}`);
  if (filters.session) words.push(`session ${filters.session}`);
  if (filters.since) words.push(`from ${filters.since}`);
  if (filters.until) words.push(`through ${filters.until}`);
  if (filters.result) words.push(`result ${filters.result}`);
  if (filters.writes) words.push('changes only');
  return words.join('; ') || 'all actions';
}
function exportRows(result, options) {
  const rows = normalizeRows(result), fileMap = recordFiles(result);
  const format = path.extname(options.to).toLowerCase();
  const filterLine = JSON.stringify(filtersOf(options));
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  const localAt = value => { const at = Date.parse(value); return Number.isFinite(at) ? new Date(at).toLocaleString('en-US') : String(value ?? ''); };
  if (format === '.jsonl') return [`{"schema":"apc-history-export.v1","filters":${filterLine},"filterWords":${JSON.stringify(filterWords(options))},"timeZone":${JSON.stringify(zone)},"check":${JSON.stringify(checkStatus(result).state)},"files":${JSON.stringify(result?.files ?? [])},"gaps":${JSON.stringify(result?.gaps ?? [])}}`, ...rows.map(row => JSON.stringify(row))].join('\n') + '\n';
  if (format === '.csv') {
    const agentsPresent = rows.some(row => row?.agent?.name || row?.agent?.model);
    const columns = ['at', ...(agentsPresent ? ['agent', 'model'] : []), 'session', 'site', 'path', 'phase', 'action', 'name', 'result', 'reason', 'write', 'approval', 'record state', 'untrusted lines', 'record session', 'record from', 'record file'];
    return [columns.join(','), ...rows.map(row => columns.map(key => safeCsv(key === 'at' ? localAt(row.at) : key === 'agent' ? historyAgentWords(row)
      : key === 'model' ? row.agent?.model : key === 'session' ? row.session?.label ?? row.session?.id
      : key === 'action' ? historyActionWords(row) : key === 'name' ? row.name ?? '' : key === 'result' ? (historyIsSessionBoundary(row) ? '' : historyResultWords(row.result))
        : key === 'reason' ? historyReasonWords(row) : key === 'approval' ? (row.approval ? `${row.approval.kind ?? ''}: ${row.approval.answer ?? ''}` : '')
        : key === 'record state' ? historyRecordWords(fileMap.get(row.file)?.state) : key === 'untrusted lines' ? fileMap.get(row.file)?.untrusted ?? 0
        : key === 'record session' ? fileMap.get(row.file)?.session ?? '' : key === 'record from' ? localAt(fileMap.get(row.file)?.from)
        : key === 'record file' ? recordWarning(fileMap.get(row.file)) : row[key])).join(','))].join('\n') + '\n';
  }
  if (format !== '.html' && format !== '.htm') usage('export format must be .html, .csv, or .jsonl');
  const agentsPresent = rows.some(row => row?.agent?.name || row?.agent?.model);
  const columns = ['at', ...(agentsPresent ? ['agent'] : []), 'session', 'site', 'path', 'what happened', 'did it work', 'name', 'reason', 'record'];
  const body = rows.map(row => `<tr>${[localAt(row.at), ...(agentsPresent ? [historyAgentWords(row)] : []), row.session?.label ?? row.session?.id ?? '', row.site, row.path,
    historyActionWords(row), historyIsSessionBoundary(row) ? '' : historyResultWords(row.result), row.name ?? '', historyReasonWords(row), recordWarning(fileMap.get(row.file))].map(value => `<td>${escapeHtml(value)}</td>`).join('')}</tr>`).join('');
  const warnings = [...fileMap.values()].map(recordWarning).filter(Boolean).concat((result?.gaps ?? []).map(gap => `Missing file ${gap.file} (named by ${gap.namedBy})`));
  const warningText = warnings.length ? `<h2>Record warnings</h2><ul>${warnings.map(value => `<li>${escapeHtml(value)}</li>`).join('')}</ul>` : '';
  return `<!doctype html><meta charset="utf-8"><title>APC history</title><style>body{font:14px system-ui}table{border-collapse:collapse}td,th{border:1px solid #bbb;padding:.3rem}</style><h1>APC history</h1><p>Filters: ${escapeHtml(filterWords(options))}; time zone: ${escapeHtml(zone)}; record: ${escapeHtml(historyRecordWords(checkStatus(result).state))}.</p>${warningText}<table><thead><tr>${columns.map(key => `<th>${key}</th>`).join('')}</tr></thead><tbody>${body}</tbody></table>\n`;
}
// Shared by the CLI, the terminal History screen and the viewer export route. It
// deliberately takes the already-read result so every surface uses the same
// escaping, formula guard and check summary.
export function historyExportText(result, options = {}) {
  const format = options.format ?? 'html';
  if (!['html', 'csv', 'jsonl'].includes(format)) throw new HistoryCliError('export format must be .html, .csv, or .jsonl');
  return exportRows(result, { ...options, to: options.to ?? `history.${format}` });
}

export async function runHistoryCli(argv = [], { env = process.env, write = text => process.stdout.write(text), error = text => process.stderr.write(text), historyRoot: injectedRoot } = {}) {
  try {
    const options = parseHistoryArguments(argv);
    if (options.command === 'help') {
      write('apc history [list|show SESSION|export --to FILE|check] [filters]\n'
        + 'list/show/export filters: --site SITE --agent NAME --session ID --since DATE --until DATE --result RESULT --writes --limit N\n'
        + 'export formats are .html, .csv and .jsonl; use --force to overwrite. check examines every history file and accepts --json only.\n');
      return 0;
    }
    const result = options.command === 'check'
      ? await loadCheck({ env, historyRoot: injectedRoot })
      : await loadHistory(options, { env, historyRoot: injectedRoot }, options.command === 'export');
    if (options.command === 'check') return outputCheck(result, options, write);
    if (options.command === 'export') {
      if (fs.existsSync(options.to) && !options.force) throw new HistoryCliError(`refusing to overwrite ${options.to}; use --force`, 'file_exists', 2);
      fs.mkdirSync(path.dirname(options.to), { recursive: true }); fs.writeFileSync(options.to, historyExportText(result, options), { mode: 0o600 });
      write(`history exported to ${options.to}\n`); return 0;
    }
    const rows = normalizeRows(result);
    if (options.json) { write(`${JSON.stringify({ ...result, rows })}\n`); return 0; }
    if (options.command === 'show') {
      if (!options.sessionArg) usage('show requires SESSION');
      write(`history for ${options.sessionArg}\n`);
      if (rows.length === 0) write('history empty (no local records found; it may be new, turned off, or hosted)\n');
      else for (const row of rows) write(`${rowText(row)}\n`);
    } else if (rows.length === 0) write('history empty (no local records found; it may be new, turned off, or hosted)\n');
    else for (const row of rows) write(`${rowText(row)}\n`);
    if (result?.next) write(`next: ${result.next}\n`);
    if (result?.gaps?.length) write(`history gaps: ${result.gaps.join(', ')}\n`);
    return 0;
  } catch (errorValue) {
    const code = Number.isInteger(errorValue?.exitCode) ? errorValue.exitCode : 1;
    error(`apc history: ${errorValue?.message ?? errorValue}\n`); return code;
  }
}
