// DRIVESAYSWHY (0.10.15, a reviewer's ruling 1 Dec 2026 17:01Z and 17:37Z): the chooser's error word, closed, and plain words
// for it. A drive that ends `chooser_error` says WHY the chooser did not answer, so a slow route never reads as a broken site.
// The word is the one the provider gave (src/apc-fast-provider.mjs) and the drive's `choose` trace row already keeps (`why`):
// timeout | network | http <status> | bad_reply | final_finish_stopped | bad_prompt; anything else is `other`. Nothing beyond
// the kind (no route URL, key, model name, body or transport message), so a hosted drive shows the same words.
// Read by src/apc-fast-drive.mjs (the record, its words, the step record) and src/apc-drive-cli.mjs (the agent-finished line).
const CHOOSER_FAULTS = Object.freeze(['timeout', 'network', 'bad_reply', 'final_finish_stopped', 'bad_prompt']);
const HTTP_FAULT = /^http [1-5]\d\d$/u;
export const chooserFaultWord = error => typeof error === 'string'
  && (CHOOSER_FAULTS.includes(error) || HTTP_FAULT.test(error)) ? error : 'other';
// The plain words per closed word (an http word: its status).
export const CHOOSER_FAULT_SAID = Object.freeze({ timeout: 'it timed out', network: 'the network failed on the way to it',
  bad_reply: 'its reply could not be read', final_finish_stopped: "the final finish's time stopped it",
  bad_prompt: 'it was sent an empty question', other: 'it failed' });
// The head of every such sentence: the drive's own words for the chooser_error end (HANDOFF.chooser_error), unchanged.
export const CHOOSER_DID_NOT_ANSWER = 'the fast chooser did not answer';
// "the fast chooser did not answer: it timed out"
export const chooserFaultSaid = word => {
  const closed = chooserFaultWord(word);
  return `${CHOOSER_DID_NOT_ANSWER}: ${closed.startsWith('http ') ? `its route replied HTTP ${closed.slice(5)}` : CHOOSER_FAULT_SAID[closed]}`;
};
// The engine's own agent finished after the gears handed up on a chooser failure: one line, said as a finish (the reply's
// head, answer and verified mark are the agent's, unchanged).
export const chooserFaultFinishedLine = word => `The${chooserFaultSaid(word).slice(3)}; the engine's agent took over and finished the task.`;
