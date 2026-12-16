// FRONTDOOR23 FC-0093: suggestions use names from this closed list only.
// No command is corrected or run, and no caller string is returned.
export const NEAREST_AGENT_OPS = Object.freeze([
  'navigate', 'observe', 'read', 'describe', 'scan', 'extract', 'find', 'document',
  'clickPhrase', 'check', 'fill', 'press', 'back', 'forward', 'search',
  'hover', 'scroll', 'drag', 'waitFor', 'settle', 'dismiss', 'refine',
  'eval', 'network', 'screenshot', 'image', 'responses', 'readData', 'download', 'verify',
  'help', 'status', 'sessions', 'ping', 'identityStatus', 'identityNavigate',
  'brokerFind', 'brokerList',
]);
const fold = name => name.normalize('NFKC').toLowerCase().replace(/[_ .\s-]/gu, '');
const folded = NEAREST_AGENT_OPS.map(name => ({ name, folded: fold(name) }));
const equality = new Map(folded.map(({ name, folded }) => [folded, name]));
const listingWords = ['list', 'ls', 'all', 'accounts', 'inventory', 'show'];
const familyAliases = new Map([
  ['identity', new Map(listingWords.map(word => [word, ['identityStatus']]))],
  ['broker', new Map([...listingWords.map(word => [word, ['brokerList', 'brokerFind']]),
    // The design explicitly pins brokerSearch -> brokerFind as a vector.
    ['search', ['brokerFind']]])],
]);
const synonyms = new Map([
  ...['click', 'tap'].map(word => [word, 'clickPhrase']),
  ...['type', 'input'].map(word => [word, 'fill']),
  ...['goto', 'open', 'visit'].map(word => [word, 'navigate']),
  ...['evaluate', 'execute', 'js'].map(word => [word, 'eval']),
  ...['wait', 'sleep'].map(word => [word, 'waitFor']),
  ['keypress', 'press'], ...['gettext', 'innertext'].map(word => [word, 'read']),
  ['snapshot', 'describe'],
]);

// An opposite action is not a spelling mistake. Its required argument travels
// with the suggestion, including in the machine-readable nearest list.
const oppositeCommands = new Map(['uncheck', 'untick', 'decheck']
  .map(name => [name, Object.freeze({ op: 'check', checked: false })]));
// Closed whole-name vocabulary only: never strip arbitrary caller prefixes to
// invent an action. No generic op/argument reverses these actions reliably.
const oppositeWithoutCommand = new Set([
  'unselect', 'deselect', 'disable', 'collapse', 'hide', 'unhide',
  ...['un', 'de', 'dis', 'non', 'no', 'not', 'dont', 'without'].flatMap(prefix =>
    [...NEAREST_AGENT_OPS, ...synonyms.keys()].map(name => prefix + fold(name))),
]);

export function opNearestGuidance(asked) {
  if (typeof asked !== 'string') return '';
  const name = fold(asked);
  return !oppositeCommands.has(name) && oppositeWithoutCommand.has(name)
    ? 'no equivalent operation and argument are available for this opposite action' : '';
}

// Unrestricted Damerau-Levenshtein: insert, delete, replace, transpose.
// The caller bounds both strings by the longest candidate plus two.
function distance(a, b) {
  const bound = a.length + b.length;
  const d = Array.from({ length: a.length + 2 }, () => Array(b.length + 2).fill(0));
  d[0][0] = bound;
  for (let i = 0; i <= a.length; i++) { d[i + 1][0] = bound; d[i + 1][1] = i; }
  for (let j = 0; j <= b.length; j++) { d[0][j + 1] = bound; d[1][j + 1] = j; }
  const last = new Map();
  for (let i = 1; i <= a.length; i++) {
    let matchingColumn = 0;
    for (let j = 1; j <= b.length; j++) {
      const matchingRow = last.get(b[j - 1]) ?? 0;
      const priorColumn = matchingColumn;
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      if (cost === 0) matchingColumn = j;
      d[i + 1][j + 1] = Math.min(d[i][j] + cost, d[i + 1][j] + 1, d[i][j + 1] + 1,
        d[matchingRow][priorColumn] + i - matchingRow - 1 + 1 + j - priorColumn - 1);
    }
    last.set(a[i - 1], i);
  }
  return d[a.length + 1][b.length + 1];
}

function nearby(asked, candidates) {
  const letters = [...asked];
  return candidates.filter(candidate => Math.abs(letters.length - candidate.folded.length) <= 2)
    .map(candidate => ({ name: candidate.name, distance: distance(letters, candidate.folded) }))
    .filter(candidate => candidate.distance <= 2)
    .sort((a, b) => a.distance - b.distance).slice(0, 3).map(candidate => candidate.name);
}

export function opNearest(asked) {
  if (typeof asked !== 'string') return [];
  const name = fold(asked);
  if (!name) return [];
  const exact = equality.get(name);
  if (exact !== undefined) return [exact];
  const opposite = oppositeCommands.get(name);
  if (opposite !== undefined) return [{ ...opposite }];
  if (oppositeWithoutCommand.has(name)) return [];
  for (const [family, aliases] of familyAliases) if (name.startsWith(family)) {
    const alias = aliases.get(name.slice(family.length));
    return alias ? [...alias] : nearby(name, folded.filter(candidate => candidate.folded.startsWith(family)));
  }
  const synonym = synonyms.get(name);
  return synonym === undefined ? nearby(name, folded) : [synonym];
}
