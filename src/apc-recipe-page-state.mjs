// Page eligibility shared by recording and discovery. No page text is retained.
const WALL_FLAGS = ['walled', 'wall', 'blocked', 'blocking', 'adBlockWall'];
const scoped = source => [source, source?.view, source?.result, source?.result?.view];
const pending = value => Array.isArray(value) ? value.length > 0 : typeof value === 'string' ? value.trim().length > 0
  : value && typeof value === 'object' ? Object.keys(value).length > 0 : value === true;
export function recipePageBlocked(...sources) {
  return sources.some(source => scoped(source).some(value => value &&
    (WALL_FLAGS.some(key => value[key]) || value.status === 'blocked'
      || value.model?.wall)));
}
// Readiness suppresses an offer for this reply only. It never invalidates a
// recording: replay decides whether the resulting witness is sufficient.
export function recipePageUnsettled(...sources) {
  return sources.some(source => scoped(source).some(value => value &&
    (value.loading === true || value.stalled === true || value.unsettled === true || value.settled === false
      || pending(value.pending) || value.readiness?.settled === false || value.model?.readiness?.settled === false)));
}
