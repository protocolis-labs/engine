// Release A's recorder API exposes the observed write counts. Private route
// admissions read the full authenticated teaching data from the route store.
import { readWarmEvidence as readEvidence } from './apc-warm-route-store.mjs';
export { warmSeal, warmProfileKey, warmEvidence, blockedTeacherSteps } from './apc-warm-route-store.mjs';
export const warmSidecars = ['warm.json'];

export async function readWarmEvidence(record, key) {
  if (record?.automatic !== true) return null;
  const evidence = await readEvidence(record, key, { includeClaimed: true });
  return evidence && { seal: evidence.seal, anySiteWrites: evidence.anySiteWrites };
}
