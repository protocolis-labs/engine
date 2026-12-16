// POSITION (0.10.5 row 5): acting at a position inside a surface. clickPhrase takes `at` (one point), drag takes `path`
// (one stroke of 2 to 64 points, no `to`), both in whole CSS pixels from the top-left of the element the phrase names —
// the pixels of the picture `image` takes of it — with `of`, the size the agent saw, optional. Checked here as JSON,
// before any page is read: by the front door (src/apc-agent-command.mjs) and again by the act itself
// (src/browser-page-position.mjs), with this one reading. Plain data: no page, no browser.
export const POSITION_POINTS_MAX = 64;
export const POSITION_PATH_MIN = 2;

const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const whole = value => Number.isSafeInteger(value) && value >= 0;
const isPoint = value => Array.isArray(value) && value.length === 2 && value.every(whole);
const isSize = value => Array.isArray(value) && value.length === 2 && value.every(n => Number.isSafeInteger(n) && n >= 1);

const AT_FORM = 'at takes one point [x, y]: two whole CSS pixels (0 or more) from the top-left of the surface the phrase names, '
  + 'the pixels of the picture image takes of it';
const PATH_FORM = `path takes one stroke of ${POSITION_PATH_MIN} to ${POSITION_POINTS_MAX} points [[x, y], …], each two whole CSS pixels `
  + '(0 or more) from the top-left of the surface the phrase names (one pointer: no list of strokes)';
const OF_FORM = 'of takes the size you saw [width, height], two whole CSS pixels (image\'s width and height, or describe\'s surfaces line)';

/** Whether the command asks for the position act (clickPhrase with `at`; drag with `at` or a list as `path`). */
export function positionGiven(command) {
  if (!record(command)) return false;
  if (command.op === 'clickPhrase') return Object.hasOwn(command, 'at');
  if (command.op === 'drag') return Object.hasOwn(command, 'at') || Array.isArray(command.path);
  return false;
}

/**
 * The position a command gives, read: `{form: 'at' | 'path', points: [[x, y], …], of: [w, h] | null}`, or
 * `{error}` (the words a refusal says). A drag's single point and a clickPhrase's path are each the other op's form.
 */
export function positionOf(command) {
  if (!positionGiven(command)) return { error: 'no position: clickPhrase takes at, drag takes path' };
  let form, points;
  if (command.op === 'clickPhrase') {
    if (!isPoint(command.at)) return { error: AT_FORM };
    form = 'at'; points = [command.at];
  } else {
    if (Object.hasOwn(command, 'at')) return { error: `drag takes path, not at: ${PATH_FORM}; one point is clickPhrase's at` };
    const path = command.path;
    if (path.length < POSITION_PATH_MIN || path.length > POSITION_POINTS_MAX) {
      return { error: `${PATH_FORM}; ${path.length} given` };
    }
    if (!path.every(isPoint)) return { error: PATH_FORM };
    form = 'path'; points = path.map(point => [point[0], point[1]]);
  }
  if (command.of !== undefined && !isSize(command.of)) return { error: OF_FORM };
  return { form, points, of: command.of === undefined ? null : [command.of[0], command.of[1]] };
}

/** The op's own keys a position act does not apply: refused by name beside a position, never dropped. */
export const POSITION_NOT_BESIDE = Object.freeze({
  clickPhrase: Object.freeze(['within', 'download', 'follow', 'pressRoles', 'target']),
  drag: Object.freeze(['to', 'toPick', 'within', 'target', 'toTarget']),
});
