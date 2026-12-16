import { getDomain } from 'tldts';

// Shared with pageLanding: registrable sites include private suffixes; local
// addresses keep their hostname. Paths, queries and task words never enter scope.
export const siteOfAddress = url => {
  try {
    const { protocol, hostname } = new URL(url);
    return ['http:', 'https:'].includes(protocol) && hostname ? getDomain(hostname, { allowPrivateDomains: true }) ?? hostname : null;
  } catch { return null; }
};

/** C1 only: an agent's ledger (including an older, unscoped one) stays pinned.
 * Called only after explicit navigation resolves, using its actual landed site.
 * Different task text replaces a drive; only ending one needs a landed site. */
export function taskScope({ ledger, command, site, landedSite, finished = false } = {}) {
  const keep = { act: 'keep' };
  if (command?.op !== 'navigate' || typeof command.url !== 'string' || command.back || command.forward
    || command.identityId !== undefined) return keep;
  const hasTask = command.task !== undefined;
  const scope = () => ({ by: ['drive', 'drive-run', 'host'].includes(command.taskBy) ? command.taskBy : 'agent',
    sites: [...new Set([site, landedSite].filter(Boolean))] });
  if (!ledger) return hasTask ? { act: 'register', scope: scope() } : keep;
  const drive = ['drive', 'drive-run'].includes(ledger.scope?.by);
  if (!drive) {
    if (!hasTask || command.task === ledger.text) return keep;
    // TASKNEXT (0.10.3): a host's task is the host's alone to replace. An agent's own task gives way to its next one
    // only once it has finished; restated mid-task it stays pinned, as before.
    const host = ledger.scope?.by === 'host';
    if (host ? command.taskBy === 'host' : finished === true || command.taskBy === 'host') return { act: 'replace', scope: scope(),
      note: host || command.taskBy === 'host' ? 'task replaced: the host registered a new task' : 'task replaced: the earlier task finished; this one is registered' };
    return { act: 'ignore', note: host ? 'task ignored: this session\'s task was registered by its host' : 'task ignored: the first registered task remains pinned' };
  }
  if (hasTask && command.task === ledger.text) {
    // Keep the task and its evidence, but an agent takes its own registration.
    // A fast rerun also outlives finish; ultrafast never shortens an existing scope.
    const by = command.taskBy === 'drive-run' ? ledger.scope.by : command.taskBy === 'drive' ? 'drive' : 'agent';
    return by === ledger.scope.by ? keep : { ...keep, scope: { ...ledger.scope, by } };
  }
  // These are already sites, not page words. Normalize before removing quote
  // delimiters/newlines so even unusual URL hostnames cannot forge a note.
  const sites = (ledger.scope.sites ?? []).map(value => String(value).normalize('NFKC').replace(/["'`\r\n]/gu, '')).join(', ');
  // TASKNEXT (0.10.3): in a run the engine drives, the task is the run's: a command that merely restates another task
  // (the run's own agent paraphrasing it) does not replace it. The drive's next run, a host, or a task stated after
  // this one finished does.
  if (hasTask && !['drive', 'drive-run', 'host'].includes(command.taskBy) && finished !== true)
    return { act: 'ignore', note: 'task ignored: this run\'s task stays pinned until it finishes' };
  if (hasTask) return { act: 'replace', scope: scope(),
    note: `task replaced: the task registered on ${sites || 'an unknown site'} ended; this one is registered` };
  if (landedSite && ledger.scope.sites?.length && !ledger.scope.sites.includes(site)
    && !ledger.scope.sites.includes(landedSite)) return { act: 'end',
    note: `task ended: the drive's task was for ${sites}` };
  return keep;
}

/** TASKNEXT (0.10.4): a finish that answered the task — the page showed the answer whole. A refused finish (ok false), one
 * the page could not confirm (unconfirmed: changed, ref lost, covered, not every value shown), a partial one, or one that
 * still names parts to show (a non-empty rest: an answer whose parts stand on different screens is finished one screen
 * at a time, and each of those replies but the last is ok) does not end the task, so the agent's next statement of a task
 * cannot replace it then. */
export function finishAnswered(command, result) {
  return command?.op === 'finish' && result !== null && typeof result === 'object' && result.ok !== false
    && result.unconfirmed !== true && result.partial !== true && result.error === undefined
    && !(Array.isArray(result.rest) && result.rest.length > 0)
    // F2 (main's ruling, 15 Nov): "finished; not shown on this page" (bounded) and a page-only finish (from 'page', no
    // words shown) are not answered finishes, as the owner's own accepted-finish check already holds.
    && result.bounded !== true && result.from !== 'page';
}
