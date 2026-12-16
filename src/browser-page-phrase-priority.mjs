import { controlName } from './pure/control-name.mjs';
// A comma-separated shortcut legend describes a key chord, not a second
// destination. Parenthesized editor controls deliberately do not qualify.
export function isShortcutLegend(candidate, phrase) {
  if ((candidate.priorityRole ?? candidate.role) !== 'link' || candidate.destination !== null) return false;
  // ONE NAME FORM (0.10.5, main 19 Nov point 3): the legend and the phrase in the one text form (format characters
  // out, every space a space; a legend's chord is its words, never split off).
  const clean = value => controlName(`${value ?? ''}`.normalize('NFKC')).text.toLowerCase();
  const wanted = clean(phrase);
  const name = clean(candidate.name ?? candidate.label);
  const tail = name.slice(wanted.length).trimStart();
  if (!wanted || !name.startsWith(wanted) || !tail.startsWith(',')) return false;
  const parts = tail.slice(1).split(',').map(part => part.trim());
  if (parts.length < 2) return false;
  const key = parts.pop();
  const modifier = /^(?:shift|option|opt|alt|ctrl|control|cmd|command|meta|win|super)$/u;
  const namedKey = /^(?:f(?:[1-9]|1[0-9]|2[0-4])|enter|return|escape|esc|tab|space|spacebar|backspace|delete|del|insert|ins|home|end|pageup|pagedown|page up|page down|arrowup|arrowdown|arrowleft|arrowright|arrow up|arrow down|arrow left|arrow right|up|down|left|right)$/u;
  return parts.every(part => modifier.test(part)) && ([...key].length === 1 || namedKey.test(key));
}

export function partitionShortcutLegends(candidates, phrase) {
  if (candidates.length < 2) return { pool: candidates, legends: [] };
  const legends = [], pool = [];
  for (const candidate of candidates) (isShortcutLegend(candidate, phrase) ? legends : pool).push(candidate);
  // With no ordinary alternative, the existing single/ambiguous act stands.
  return legends.length && pool.length ? { pool, legends } : { pool: candidates, legends: [] };
}

// The remembered list and its reply must have the same order and count.
export function phraseChoicesWithLegends(pool, legends, pickPool = null) {
  if (!legends.length) return pool;
  // The account surface chooses explicit picks in its original bounded
  // pool. Reorder its offered rows without offering an unreachable index.
  const selectable = pickPool === null ? null : new Set(pickPool.slice(0, 8));
  const offered = candidate => selectable === null || selectable.has(candidate);
  // Legends are listed last and keep their place within the cap of 8: ordinary
  // candidates make room for them, so a capped list never drops a legend main offered.
  const legendsIn = legends.filter(offered).slice(0, 8);
  return [...pool.filter(offered).slice(0, 8 - legendsIn.length), ...legendsIn];
}

// Keep only a strictly better semantic tier. Equal candidates stay ambiguous.
// Explicit picks are handled by the caller before applying this preference.
// `aliases: false` keeps main's main-region pick only: a caller without the runtime's SAME_PLACE proof
// (the direct driver's ONE_ITEM proof rejects two worded links) must not get restored aliases back.
export function preferPrimaryPhrase(candidates, phrase, { aliases = true } = {}) {
  // ONE NAME FORM (0.10.5, review C3): a name and the phrase in the one name form. A hint the phrase wrote is read
  // with each name's own hint; a phrase without one reads every name bare, so two controls of one name with different
  // hints rank alike (ambiguous, main 19 Nov 1b), as two of one name do.
  const formed = text => controlName(`${text ?? ''}`.normalize('NFKC'));
  const hinted = formed(phrase).hint !== null;
  // (H14: a hint in its chord's one spelling: "Archive (Cmd+E)" and "Archive (⌘E)" read alike.)
  const clean = text => {
    const { name, hint, chord } = controlName(`${text ?? ''}`.normalize('NFKC'), true);
    return (hinted && hint !== null ? `${name} ${chord}` : name).normalize('NFKC').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  };
  const wanted = clean(phrase), words = wanted.split(' ').filter(Boolean);
  if (!words.length || candidates.length < 2) return candidates;
  const button = candidate => (candidate.priorityRole ?? candidate.role) === 'button' || candidate.type === 'button';
  const rank = candidate => {
    const name = clean(candidate.name || candidate.label || candidate.says);
    const tokens = name.split(' ').filter(Boolean);
    const near = words.every(word => tokens.includes(word)) && tokens.length <= words.length + 1;
    // Only compare button-vs-link when a button closely names the request.
    const nameRank = button(candidate) && name === wanted ? 3 : button(candidate) && near ? 2 : 1;
    const region = candidate.contentRegion ?? candidate.region;
    const regionRank = region === 'main' ? 2 : ['aside', 'nav'].includes(region) ? 0 : 1;
    return [nameRank, regionRank];
  };
  const ranks = candidates.map(rank);
  const bestName = Math.max(...ranks.map(rank => rank[0]));
  // A closely named button still outranks a help link across surfaces.
  // Foreground/within narrowing already ran: if controls of that same kind
  // remain in both a passive dialog and the page, leave their choice to the
  // caller, including buttons whose dialog label adds a qualifier (FC-0155).
  const semantic = bestName > 1 ? candidates.filter(button) : candidates;
  if (semantic.some(candidate => candidate.region === 'dialog')
    && semantic.some(candidate => candidate.region !== 'dialog')) return semantic;
  const named = candidates.filter((_, i) => ranks[i][0] === bestName);
  const namedRanks = ranks.filter(rank => rank[0] === bestName);
  // A main content region has to exist before ambient page placement can
  // narrow anything. Ordinary sets of equal buttons retain their old list.
  if (!namedRanks.some(rank => rank[1] === 2)) return named;
  if (!aliases) return named.filter((_, i) => namedRanks[i][1] === 2);
  // Region preference chooses destinations, not individual aliases of
  // them. Restore only plain navigation aliases: a scripted/download alias
  // would poison the later DOM proof and turn a correct main action into a
  // question. The proof still counts all plain aliases (FC-0156/round 2c).
  const mainDestinations = named.filter((candidate, i) => namedRanks[i][1] === 2
    && (candidate.priorityRole ?? candidate.role) === 'link' && candidate.plainNavigation !== false
    && typeof candidate.destination === 'string');
  const sameScope = (a, b) => a.scopeIndex === b.scopeIndex && a.surface === b.surface;
  return named.filter((candidate, i) => namedRanks[i][1] === 2
    || (candidate.priorityRole ?? candidate.role) === 'link' && candidate.plainNavigation !== false
      && mainDestinations.some(main => main.destination === candidate.destination && sameScope(main, candidate))
      // Restoring aliases must not exceed the later equivalence proof's cap.
      && named.filter(other => other.destination === candidate.destination && sameScope(other, candidate)
        && other.plainNavigation !== false).length <= 40
      // SAME_PLACE treats links sharing a list/table holder as row controls.
      // Do not restore an alias that would make that proof fail.
      && !(candidate.navigationRow && named.some(other => other !== candidate
        && other.destination === candidate.destination && sameScope(other, candidate)
        && other.navigationRow === candidate.navigationRow)));
}

// Serializable layout facts, used for the direct-driver action path too. The
// tier is priorityRole: merged into a candidate it must never replace the
// candidate's own ARIA role, which a pick re-checks (LISTID24).
export function phrasePriorityInPage(node) {
  const role = node.getAttribute('role')?.split(/\s+/u).find(value => ['button', 'link', 'tab', 'menuitem', 'option'].includes(value))
    ?? (node.tagName === 'BUTTON' || node.tagName === 'INPUT' ? 'button' : node.tagName === 'A' ? 'link' : 'control');
  const destination = node.tagName === 'A' && /^https?:/iu.test(`${node.href ?? ''}`)
    && `${node.href}`.split('#')[0] !== `${node.ownerDocument.location.href}`.split('#')[0]
    ? `${node.href}|${node.getAttribute('target') ?? ''}` : null;
  const parent = element => element.parentElement ?? element.getRootNode?.()?.host ?? null;
  // Match SAME_PLACE's plain-link requirements before restoring an alias.
  // Keep destination itself intact for the later proof and shortcut ranking.
  const handlers = ['onclick', 'onmousedown', 'onmouseup', 'onpointerdown', 'onpointerup', 'ontouchstart', 'ontouchend'];
  const scripted = element => handlers.some(name => element.getAttribute?.(name) != null || typeof element[name] === 'function');
  let plainNavigation = destination !== null && node.getAttribute('download') === null
    && ['', 'link'].includes(`${node.getAttribute('role') ?? ''}`.trim().toLowerCase()) && !scripted(node);
  for (let at = parent(node), depth = 0; plainNavigation && at && at !== node.ownerDocument.body && depth < 80; at = parent(at), depth += 1) {
    if (scripted(at)) plainNavigation = false;
  }
  // A document-local structural address, used only to compare row holders.
  // Include shadow hosts so different roots cannot produce the same address.
  const holder = node.closest?.('tr, li, [role~="row"], [role~="listitem"], [role~="option"], article')?.parentElement;
  let navigationRow = null;
  if (plainNavigation && holder) {
    const path = [];
    for (let at = holder; at; at = parent(at)) {
      path.push([...at.parentNode?.children ?? []].indexOf(at));
      if (!at.parentElement && at.getRootNode?.()?.host) path.push('shadow');
    }
    navigationRow = path.join('/');
  }
  let main = false;
  for (let at = node, depth = 0; at && depth < 80; at = parent(at), depth += 1) {
    if (at.matches?.('aside, nav, header, footer, [role~="complementary"], [role~="navigation"], [role~="banner"], [role~="contentinfo"]'))
      return { priorityRole: role, destination, plainNavigation, navigationRow, contentRegion: 'aside' };
    if (at.matches?.('main, article, [role~="main"]')) main = true;
  }
  if (main) return { priorityRole: role, destination, plainNavigation, navigationRow, contentRegion: 'main' };
  // Without a main landmark, the largest content panel supplies the same
  // signal. Stay neutral if no structural region exists.
  const root = node.getRootNode();
  let largest = null, area = 0;
  for (const region of root.querySelectorAll('section, [role~="region"], body > div')) {
    const box = region.getBoundingClientRect(), next = box.width * box.height;
    if (next > area) { largest = region; area = next; }
  }
  return { priorityRole: role, destination, plainNavigation, navigationRow, contentRegion: largest?.contains(node) ? 'main' : 'page' };
}
