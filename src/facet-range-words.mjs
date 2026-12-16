// The same reviewed range comparison used by conditions hints, after discovery.
import { compileTask } from './task-checklist.mjs';
import { taskRangeOptions } from './pure/task-range-options.mjs';
export function rangeWordsPlan(group, want) {
  if (want?.kind !== 'words' || want.values?.length !== 1 || !['options', 'select'].includes(group.kind)) return null;
  const words = want.values[0];
  // The legacy argument reader truncates at 80; a cut phrase is not a range.
  if (typeof words !== 'string' || words.length >= 80) return null;
  const ranges = compileTask(words).conditions.filter(condition => condition.kind === 'range');
  if (ranges.length !== 1) return null;
  const condition = ranges[0];
  if (condition.strength !== 'firm' || condition.span.start !== 0 || condition.span.end !== words.length) return null;
  const options = group.kind === 'select' ? group.select?.options ?? [] : group.options ?? [];
  if (!options.length) return null; // Existing discovery must first expose labels.
  const answer = taskRangeOptions({condition, groups:[{title:group.title, options:options.map(option=>({label:option.label,applied:false}))}]});
  const single = group.kind === 'select' || group.multi === false;
  const chosen = answer.options.map(option=>option.label);
  let reason = /\b(?:counts?|number|zones?|guarantees?)\b/iu.test(group.title) ? 'different_quantity' : null;
  reason ??= condition.name === 'duration' && ['mo','month'].includes(condition.unit) ? 'incomparable' : null;
  if (!chosen.length) reason ??= answer.reason ?? 'not_found';
  else if (answer.partial) reason ??= 'looser';
  else if (single && (answer.narrower || chosen.length !== 1)) reason ??= 'narrower';
  if (chosen.some(label=>options.filter(option=>option.label===label).length!==1
    || options.some(option=>option.label===label&&(option.disabled||option.hidden||option.stateless||option.indeterminate)))) reason ??= 'unavailable';
  const kind = group.kind === 'select' ? 'select' : 'options';
  if (reason) return {kind,rangeRefusal:{words,reason,options:chosen},...(kind==='options'?{choose:[]}:{missing:true,options:chosen})};
  return kind==='select'?{kind,option:chosen[0],rangeWords:{words}}:{kind,choose:chosen,rangeWords:{words}};
}
