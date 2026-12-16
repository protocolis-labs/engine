// Intent compatibility only: selected labels are not proof of current page state.
import { taskRangeOptions } from './pure/task-range-options.mjs';
const key = value => typeof value === 'string' ? value.normalize('NFKC').replace(/\s+/gu, ' ').trim().toLowerCase() : '';
export function sameRangeFilterIntent(left, right) {
  const range = left?.source === 'compiled' && left.kind === 'range' ? left : right?.source === 'compiled' && right.kind === 'range' ? right : null;
  const applied = left?.source === 'applied-refine' ? left : right?.source === 'applied-refine' ? right : null;
  if (!range || !applied || range === applied || range.strength !== 'firm' || applied.kind !== 'facet'
    || key(range.name) !== key(applied.name) || range.negated || range.optional || range.requiresPicker
    || applied.negated || applied.optional || applied.requiresPicker) return false;
  if (Object.keys(applied).some(name => !['kind', 'name', 'want', 'source', 'facet', 'labels', 'conflict'].includes(name))) return false;
  const labels = applied.labels;
  if (!Array.isArray(labels) || !labels.length || labels.length > 256
    || labels.some(label => typeof label !== 'string' || !label.trim())) return false;
  const result = taskRangeOptions({ condition: range,
    groups: [{ title: applied.facet, options: labels.map(label => ({ label, applied: true })) }] });
  // Never drop an outside/unread/incomparable sibling to make a set agree.
  return result.options.length === labels.length && !result.incomparable?.length
    && labels.every(label => result.options.some(option => option.label === label));
}
