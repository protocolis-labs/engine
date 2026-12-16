// WARM RECORDING (release A), R3/R4: the worker thread's entry. It runs only the pure build job and answers plain
// fields. The main thread starts it when the first job is queued and ends it when none is left.
import { parentPort } from 'node:worker_threads';
import { buildRecordingJob } from './apc-recipe-build-job.mjs';

parentPort?.on('message', message => {
  let result;
  try { result = buildRecordingJob(message.rows, message.options); }
  catch { result = { recipe: null, digest: null, warmSteps: null, slotRecorded: null, diagnostics: [{ reason: 'other' }] }; }
  parentPort.postMessage({ id: message.id, result });
});
