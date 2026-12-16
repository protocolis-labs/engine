// HANDBACKFRONT0104 (required item 5, the task kept in front of the agent). The task, exactly as given, with every condition,
// negation and asked-for output it states, is put before the agent once more on every model request of the run from its
// fourth on (the owner's speed rule: requests one to three are the base's; the first carries the task in its opening
// message). The drive CLI applies it there (src/apc-drive-cli.mjs, requestNumber >= 4). The reminder is call-local: it is added to the request, never stored in the
// conversation, so the conversation does not grow by it and nothing another stage pushed into it is lost. It marks nothing
// done, recompiles nothing, and adds no instruction of its own beyond saying the whole task still applies.
// (review 7) ORDER: the engine's words the agent must act on stay the last thing it reads. A user message the engine added
// after the agent's last call (a finish correction, a final-finish push, a typed veto, a check hold, a lower gear's report)
// stays last: the task goes just before the first of them. A result the agent loop marked as refused (REFUSED) stays last:
// the task goes just before the agent's call that drew it. Otherwise the task is last.
export const TASK_IN_VIEW_LEAD = 'Original task (every part of it still applies):\n';
export const REFUSED = Symbol.for('apc.handbackfront0104.refused');

export function taskInView(messages, task) {
  if (!Array.isArray(messages) || messages.length <= 2 || typeof task !== 'string' || !task.trim()) return messages;
  const line = { role: 'user', content: `${TASK_IN_VIEW_LEAD}${task}` };
  let call = messages.length - 1;
  while (call > 1 && messages[call]?.role !== 'assistant') call--;
  const trailing = messages.slice(call + 1);
  const firstUser = trailing.findIndex(message => message?.role === 'user');
  const at = trailing.some(message => message?.role === 'tool' && message[REFUSED] === true) && messages[call]?.role === 'assistant' ? call
    : firstUser >= 0 ? call + 1 + firstUser : messages.length;
  return [...messages.slice(0, at), line, ...messages.slice(at)];
}
