import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
// Calibration is release-owned: update this digest only with reviewed live
// evidence. Download writes cannot enter the engine tree; a hash mismatch is
// still fail-closed, including a table changed before this process started.
const TABLE_SHA256 = 'efb26cb421c5d394e99adf957c93aa7ee2e25196d9d65678adbb6bda78a8aad7';
const path = new URL('../research/experiments/exp239-warm-session-owner/task-precision.json', import.meta.url);
const trusted = new WeakSet();
let cached;
export function loadTaskPrecision() {
  if (cached) return cached;
  let source;
  try {
    const bytes = readFileSync(path, 'utf8');
    source = createHash('sha256').update(bytes).digest('hex') === TABLE_SHA256 ? JSON.parse(bytes) : null;
  } catch { source = null; }
  const rules = Object.create(null);
  if (source?.schema === 'apc-task-precision.v1' && source.origin === 'live' && Array.isArray(source.sites)
    && new Set(source.sites.filter(site => typeof site === 'string' && site)).size >= 20) {
    for (const [rule, row] of Object.entries(source.rules ?? {})) {
      if (row?.source === 'live' && Number.isSafeInteger(row.total) && row.total >= 60
        && Number.isSafeInteger(row.correct) && row.correct >= 0 && row.correct <= row.total
        && row.correct / row.total >= .98) rules[rule] = Object.freeze({ correct: row.correct, total: row.total });
    }
  }
  const table = Object.freeze(rules); trusted.add(table); cached = table; return table;
}
export function taskRuleAllowed(table, rule) { return trusted.has(table) && Object.hasOwn(table, rule); }
