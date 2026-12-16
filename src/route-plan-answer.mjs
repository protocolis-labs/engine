// Travel-time controls can answer a duration question. They cannot, by
// themselves, give a traveller the route requested in an itinerary question.
const plan = /\b(?:plan (?:me )?(?:an? |the |my |our )?(?:trip|journey|route|itinerary)|(?:give|show|find|provide) (?:me |us )?(?:the |an? )?(?:route|directions|itinerary)|how (?:do|can|should) (?:i|we) (?:get|travel) from)\b/iu;
const time = /\b\d+(?:[.,]\d+)?\s*(?:(?:hours?|hrs?|h)(?:\s*\d+(?:[.,]\d+)?\s*m\b)?|minutes?|mins?|seconds?|secs?|s)\b/giu;
const mode = /\b(?:best|fastest|driving|drive|car|walking|walk|cycling|bicycling|bike|transit|bus|train|rail|about|approx(?:imately)?)\b/giu;

export const requestsRoutePlan = task => typeof task === 'string' && plan.test(task);
export function onlyTravelTimes(selected) {
  const values = typeof selected === 'string' ? [selected] : selected;
  if (!Array.isArray(values) || !values.length || values.length > 20) return false;
  let hasTime = false;
  for (const value of values) {
    if (typeof value !== 'string' || value.length > 300) return false;
    const remainder = value.replace(time, '');
    if (remainder !== value) hasTime = true;
    else if (value.replace(mode, '') === value) return false;
    if (/[^\s,.:|/()–—-]/u.test(remainder.replace(mode, ''))) return false;
  }
  return hasTime;
}

export function routePlanAnswer(values, state) {
  const note = state === 'pending' || state === 'failed'
    ? 'The route details did not load before I finished. I could only report travel-time estimates.'
    : 'I could only report travel-time estimates. I could not confirm a route.';
  return { answer: [note, ...values], details: [], cited: values };
}
