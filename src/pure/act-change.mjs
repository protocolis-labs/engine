// DEADEND23 D7: a registered act with complete quiet evidence may say the page
// shows no change. JSON only; page reads, clocks and advice belong to the caller.
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const owns = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
const stamp = value => object(value) && typeof value.url === 'string' && value.url.length > 0
  && Number.isSafeInteger(value.documentGeneration) && value.documentGeneration >= 0;
const sameJson = (left, right) => {
  if (left === right) return true;
  if (Array.isArray(left) && Array.isArray(right)) return left.length === right.length
    && left.every((value, at) => sameJson(value, right[at]));
  if (!object(left) || !object(right)) return false;
  const keys = Object.keys(left);
  return keys.length === Object.keys(right).length && keys.every(key => owns(right, key) && sameJson(left[key], right[key]));
};
const quietEffect = effect => effect === null || effect === undefined || (object(effect) && effect.reading === 'nothing'
  && Object.keys(effect).every(key => ['reading', 'scope', 'target', 'acts'].includes(key)));
const knownFocus = value => object(value) && object(value.focus) && value.focus.unknown !== true
  && (value.focus.none === true || typeof value.focus.role === 'string');
const outcomes = ['download', 'pager', 'opened', 'popup', 'completed', 'dialogs', 'held', 'followed', 'handedBack', 'page', 'challenge', 'notice', 'pageValue'];

/** {op:'decide', action, reply, before, after, navigationPending, appeared,
 * shownRead, disappeared, effectRead, settled, focusBefore?, focusAfter?}
 * -> {changed:false} | {}; finalize removes only this rule's advice. */
export function actChange(input) {
  if (input?.op === 'finalize') {
    const { reply, action } = input;
    if (!object(reply) || reply.changed !== false || !['clickPhrase', 'press'].includes(action)
      || !(reply.next === `the ${action} registered but the page shows no change: describe before repeating it`
        || action === 'clickPhrase' && [
          'pressing these words (not marked as a control) changed nothing here: clickPhrase one of the controls beside them (asText)',
          'pressing these words (not marked as a control) changed nothing here: describe before repeating it',
        ].includes(reply.next))
      || (input.then === undefined && !outcomes.some(key => owns(reply, key)))) return reply;
    const { changed, next, ...ordinary } = reply;
    return ordinary;
  }
  if (input?.op !== 'decide' || !['clickPhrase', 'press'].includes(input.action)) return {};
  const { reply, before, after, settled } = input;
  if (!object(reply) || reply.ok !== true || reply[input.action === 'press' ? 'pressed' : 'activated'] !== true
    || reply.unconfirmed === true || owns(reply, 'next') || owns(reply, 'changed') || input.then !== undefined) return {};
  if (input.action === 'press' && !['Enter', 'Space'].includes(reply.key)) return {};
  if (!stamp(before) || !stamp(after) || before.url !== after.url || before.documentGeneration !== after.documentGeneration
    || input.navigationPending !== false || reply.navigating === true) return {};
  if (input.shownRead !== true || input.disappeared !== false || input.appeared !== null
    || input.effectRead !== true || !object(settled) || settled.settled !== true || settled.reason !== 'settled'
    || !Array.isArray(settled.heldBy) || settled.heldBy.length !== 0 || settled.loading === true) return {};
  if (outcomes.some(key => owns(reply, key)) || reply.disappeared === true || !quietEffect(reply.effect)) return {};
  // A confirmed stateful widget or a notice already carries evidence of a
  // change, even if another existing observation could not read that change.
  if (object(reply.widget) && (reply.widget.confirmed || reply.widget.stateFrom)) return {};
  if (input.action === 'press' && (reply.moved || !knownFocus(input.focusBefore) || !knownFocus(input.focusAfter)
    || !sameJson(input.focusBefore.focus, input.focusAfter.focus))) return {};
  return { changed: false };
}
