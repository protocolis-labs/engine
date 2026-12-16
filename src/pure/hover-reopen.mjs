// Page names are already masked by the secret display contract.
const clean = value => typeof value === 'string' ? value.normalize('NFKC').replace(/["'`\r\n]/gu, ' ').replace(/\s+/gu, ' ').trim().slice(0, 80) : '';
export function hoverReopen(input = {}) {
  if (input.op === 'decide') {
    const { site, facts, memory, top, cover, busy, reopened } = input;
    const unknown = facts === 'unknown' || facts?.unread === true;
    const unshown = !!facts?.unshown;
    const eligible = unshown && !!facts.shared && !!memory && top === true && !cover?.modal && !cover?.consent && !reopened;
    if (site === 'position') return { decision: unshown && facts.reachable === false || facts?.held && ['region','holder'].includes(facts.shared) ? 'hold' : 'wheel' };
    if (site === 'close') return { decision: unknown || unshown ? 'skip' : 'close' };
    if (site === 'cover') return { decision: unknown ? 'refuse' : !unshown ? 'take' : eligible ? 'reopen' : facts.reachable === false ? 'refuse' : 'skip' };
    if (site === 'visible') return { decision: unknown ? 'refuse' : !unshown ? 'take' : eligible ? 'reopen' : 'refuse' };
    // A reachable target keeps main's ladder; close is then decided by site 'close' on a fresh read.
    if (site === 'recovery') return { decision: unknown ? 'ladderNoClose' : !unshown ? 'ladder' : facts.reachable === false && busy ? 'wait' : eligible ? 'reopen' : facts.reachable === false ? 'stop' : reopened ? 'ladderNoClose' : 'ladder' };
    return { error: 'bad_input' };
  }
  if (input.op === 'reply') {
    const trigger = clean(input.trigger), opener = clean(input.opener?.name);
    if (input.activated === true) return { recovered: 'reopened', reopened: { by: 'hover', trigger } };
    const kind = input.unshown === 'collapsed' ? 'collapsed' : 'transparent';
    let next;
    if (input.reopened && input.opened) {
      const because = input.refused === 'pointer_changed' ? 'pointer admission changed after movement'
        : input.refused === 'admission_changed' ? 'pointer admission changed before input'
          : input.refused === 'press_checks' ? 'the target did not pass its press checks' : null;
      next = `the menu showed it again${trigger ? ` after hovering "${trigger}"` : ''}${because ? `; the press was refused because ${because}` : ''}; nothing was pressed. Describe after hovering it`;
    }
    else if (opener && input.opener.expanded) next = `a closed menu or panel holds it; nothing was pressed. clickPhrase "${opener}" first: it opens it`;
    else if (input.reopened && trigger) next = `the menu did not show it again after hovering "${trigger}"; nothing was pressed. It may close as the pointer leaves "${trigger}": describe after hovering it`;
    else if (opener) next = `a menu shown only while pointed at holds it; nothing was pressed. hover "${opener}", then clickPhrase it`;
    else next = `it is laid out but not shown (${kind === 'collapsed' ? 'collapsed or clipped away' : 'faded out'}); nothing was pressed. Open or hover what holds it, then try again`;
    return { activated: false, forced: false, reason: 'control_covered', ...(input.coveredBy ? { coveredBy: input.coveredBy } : {}), unshown: kind, ...(opener ? { opener: { name: opener, expanded: input.opener.expanded === true } } : {}), ...(input.reopened ? { reopen: { trigger, opened: input.opened === true } } : {}), next };
  }
  return { error: 'unknown_op' };
}
