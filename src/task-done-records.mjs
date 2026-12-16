// Value-blind verdict records shared by journal, report and benchmark consumers.
// Admission remains a separate record and never establishes completion.
import { deepFreeze } from './task-binding.mjs';
import { validateTaskDoneRecord } from './task-reply-codec.mjs';
const digest=value=>typeof value==='string' && /^[0-9a-f]{64}$/u.test(value);
// The render class of a finish the proof port certified: its certificate was
// delivered with the contract's echo or with the contract's name, or it could
// not be delivered within the reply bound. A code, never a value.
const renderClass=record=>!Object.hasOwn(record,'render')
  || (record.tier?['echo','name','answer-name'].includes(record.render):record.render==='not-rendered-size');
export function taskDoneRecord(record) {
  if(!validateTaskDoneRecord(record) || record.tier && !digest(record.contractSha256)
    || !record.tier && Object.hasOwn(record,'contractSha256') || !renderClass(record))throw new TypeError('task_done_record');
  const keys=['schema','status','tier','contractSha256','bindingHash','proofMs','proofComputed','needs','counts','render'];
  return deepFreeze(structuredClone(Object.fromEntries(keys.filter(key=>Object.hasOwn(record,key)).map(key=>[key,record[key]]))));
}
export function taskDoneBenchmarkRecord(record) {
  return deepFreeze({...taskDoneRecord(record),schema:'apc-task-done-benchmark.v1'});
}
