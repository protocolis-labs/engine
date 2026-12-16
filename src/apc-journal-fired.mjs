// Offline integration seam: no engine imports, changes, or process effects.
export const JOURNAL_FIRED = Symbol('journalFired');
const NAME = /^[A-C][0-9]{1,2}\.[a-z][a-z0-9_]{1,31}$/;
export function markFired(response, name) {
  try {
    if (response && typeof response === 'object') {
      const names = response[JOURNAL_FIRED] instanceof Set ? response[JOURNAL_FIRED] : new Set();
      names.add(name);
      Object.defineProperty(response, JOURNAL_FIRED, {value: names, enumerable: false, configurable: true});
    }
  } catch { /* Journal-only exposure must not break a frozen reply. */ }
  return response;
}
export function firedNames(response, vocabulary) {
  const names = response?.[JOURNAL_FIRED];
  if (!(names instanceof Set)) return [];
  return [...names].filter(name => typeof name === 'string' && NAME.test(name) && vocabulary.has(name)).sort().slice(0, 16);
}
export function prepareJournal(response, entry, vocabulary, scrub) {
  // Capture BEFORE scrub: plain-object reconstruction discards symbols.
  const fired = firedNames(response, vocabulary);
  const publicResponse = scrub(response);
  return {response: publicResponse, entry: fired.length ? {...entry, fired} : entry};
}
