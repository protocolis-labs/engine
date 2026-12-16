// Shared owner/ops policy. Explicit link counts, links:true, and even an
// empty query retain the existing surface reader's behavior.
export function describeOptions(command) {
  return {
    ...(command.full === true ? { full: true } : {}),
    ...(command.links === undefined && command.query === undefined ? { compactLinks: true } : {}),
    ...(Number.isSafeInteger(command.links) ? { linkLimit: command.links } : {}),
    ...(typeof command.query === 'string' ? { query: command.query } : {}),
    // REL0105-WINDOWS (Gap 5, rule A): the region describe is limited to (clickPhrase's region rule).
    ...(typeof command.within === 'string' && command.within.trim() ? { within: command.within } : {}),
  };
}
