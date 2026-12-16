// Request listing maintenance belongs to the response's delivery boundary, not its promise resolution.
import { runInSlices } from './after-delivery-slices.mjs';
import { exploreRequestPairings } from './request-write-pairings.mjs';
const pending = new WeakMap();
export function requestPairingListing(listing, capture, store, options) {
  const result = exploreRequestPairings(capture, store, { ...options, defer: task => pending.set(listing, task) });
  // Cached tokens from an older source cannot appear as current pairings.
  const tokens = new Set(listing.operations.filter(item => item.status === 'mapped').map(item => item.token));
  Object.assign(listing, result, { pairings: result.pairings.filter(item => tokens.has(item.write) && tokens.has(item.readback)) });
  return listing;
}
// After delivery the task runs in slices that give way to commands. A task that cannot be sliced runs as one callback.
const inSlices = task => (task.steps ? runInSlices(task.steps) : setImmediate(task));
export function requestPairingsDelivered(listing, defer = inSlices) {
  const task = pending.get(listing);
  if (!task) return;
  pending.delete(listing);
  defer(task);
}
