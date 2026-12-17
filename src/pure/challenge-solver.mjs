// Challenge Solver — the engine's own machinery for the captcha class:
// the complex verification challenges (image grids, point-select,
// drag and slider puzzles) that the patience/dwell/widget tools do not
// address. Pure: no browser, no filesystem, no model calls. The browser
// side (region discovery, capture, input) is CHALLENGEVIEW20's runtime;
// model outputs (CLIP similarities, OWL detections) arrive here as plain
// data from the lazy adapter (src/challenge-solver-models.mjs); this
// module only decides and computes, so every rule is testable on a
// virtual clock with synthetic images.
//
// Evidence order (the 2026 literature, verified against its sources):
//   - GRID ("select all squares containing a bus"): per-cell zero-shot
//     similarity, positive minus negative prompt ("Robot Visions", ISC
//     2026 — 2 prompts, per-tile score, one threshold), with the
//     full-image detection route ("OWL-ViT/OWLv2 boxes mapped to cells
//     by tile overlap") for partial-object tiles the per-cell route
//     scores poorly.
//   - POINT-SELECT ("click the traffic light"): detection on the whole
//     region, best box center.
//   - SLIDER (jigsaw "slide to fit"): deterministic geometry — Sobel
//     edge maps and a zero-mean normalized cross-correlation of the
//     piece against the background, searched only in the piece's own
//     y-band (the DOM knows where the piece sits vertically). No model
//     involved; reported 90-99% position accuracy at millisecond cost.
//   - ROTATION with a reference image: the same correlation restricted
//     to an annulus; rotation without a reference has no verified
//     deterministic solver and is refused.
//   - TEXT puzzles are out of scope here (no OCR/VLM lane in v1).
//
// The retry that makes per-challenge accuracy into per-session
// reliability lives in the gate (bounded attempts, one fresh observation
// after each answer); this module is one attempt.
import { inside, center } from './challenge-view.mjs';

export const SOLVER_SCHEMA = 'apc-challenge-solver.v1';

// One place for every tunable the solver uses. Each is a starting value
// from a measured source, not an optimum: the thresholds are the
// published figures of the pipelines they came from.
export const SOLVER_POLICY = Object.freeze({
  // Gate-side: attempts per captcha arrival, and the per-attempt bound
  // handed to the port (discover/measure/capture/model/input must fit).
  maxAttempts: 3,
  attemptBudgetMs: 18_000,
  // GRID, per-tile zero-shot: sim(positive) - sim(negative) >= threshold
  // selects the tile ("Robot Visions": ViT-B/32 0.02, ViT-H/14 0.01).
  gridThreshold: 0.02,
  // CAPTCHAAUTOSOLVE1612: the grid's own split picks tiles (clipCellSelections); a picked tile must still clear this
  // floor on the raw-similarity difference (a tile far more like "something else" is never clicked).
  gridFloor: -0.01,
  // Detection routes: confidence floor for a box to count ("Robot
  // Visions": 0.5), and how much of a cell a box must overlap to select
  // it (10% of the tile's area).
  detectionConfidence: 0.5,
  tileOverlap: 0.10,
  // Geometry: a template-match peak below this does not answer (the
  // correlation did not find the piece; scalebrowser gates at 0.85 and
  // verified shape correlation is the reliable lane — ours is on edge
  // maps, so the floor starts lower and the gate retries on failure).
  matchScoreFloor: 0.55,
});

export class ChallengeSolverError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'ChallengeSolverError';
    this.code = code;
  }
}

function fail(code, message) {
  throw new ChallengeSolverError(code, message);
}

const clean = word => `${word ?? ''}`.toLowerCase().replace(/[.,!?;:"']+$/gu, '').trim();

// Leading filler a captured phrase can shed: articles, counting words and
// the challenge's own container nouns ("the picture of a palm tree" keeps
// "palm tree"). One noun phrase of at most a few words remains.
const FILLER = /^(?:a|an|the|all|any|every|one|image|images|square|squares|tile|tiles|picture|pictures|photo|photos|of|that|which)\b[\s-]*/iu;
function stripFiller(text) {
  let rest = text.trim();
  for (;;) {
    const matched = FILLER.exec(rest);
    if (!matched) return rest || null;
    rest = rest.slice(matched[0].length).trim();
    if (!rest) return null;
  }
}

// A named thing is a few words. A following clause ("if there are none,
// click skip") or a button label is the widget's, not the thing's.
const CLAUSE = /\b(?:if|once|when|then|please|click|skip|verify)\b/u;
const CONTENT = /\b(?:containing|contains|contain|showing|shows|show|depicting|depicts|depict|with)\b/u;
const SELECTION = /\b(?:select|choose|find|pick|click)\b/u;

function phraseOf(raw) {
  const cut = `${raw ?? ''}`.split(/[.!?;:,]/u)[0].split(CLAUSE)[0];
  const word = stripFiller(clean(cut));
  if (!word || word.length < 2 || word.length > 48 || word.split(/\s+/u).length > 4) return null;
  if (/^(?:image|square|tile|picture|photo|thing|object|item|one)s?$/u.test(word)) return null;
  if (/^(?:if|once|when|then|please|click|skip|verify|with|of)$/u.test(word)) return null;
  return word;
}

/**
 * The keyword a challenge's own instructions name — "select all images
 * containing a bus" carries "bus". The object may be the rest of that
 * line or the next line ("select all squares with" / "bicycles" / "if
 * there are none, click skip"); a following clause and a button label
 * are not the thing. Bounded, lowercased, punctuation stripped; null
 * when no instruction names a thing. Site-neutral by construction: the
 * wording is read from the challenge, never mapped from a vendor or a
 * domain.
 */
export function instructionKeyword(instructions) {
  if (arguments.length !== 1 || typeof instructions !== 'string' || !instructions.trim()) return null;
  const lines = instructions.toLowerCase().slice(0, 2_000).split(/\n+/u)
    .map(line => line.replace(/\t/gu, ' ').trim()).filter(Boolean);
  // The content verb's object is the thing, including when the widget
  // puts that object on the next line and keeps talking afterwards.
  for (let i = 0; i < lines.length; i++) {
    if (!SELECTION.test(lines[i]) || !CONTENT.test(lines[i])) continue;
    const after = lines[i].slice(lines[i].search(CONTENT)).replace(CONTENT, '').trim();
    const onLine = phraseOf(after);
    if (onLine) return onLine;
    const next = lines[i + 1];
    if (next && !CLAUSE.test(next)) {
      const below = phraseOf(next);
      if (below) return below;
    }
  }
  // No content verb: the selection verb's own object is the thing
  // ("click the traffic light", "the picture of a palm tree").
  for (const line of lines) {
    if (CONTENT.test(line) || !SELECTION.test(line)) continue;
    const selected = /(?:select|choose|find|pick|click)\s+(?:all|any|every|the)?\s*([a-z][a-z -]{1,48})/u.exec(line);
    const word = phraseOf(selected?.[1] ?? '');
    if (word) return word;
  }
  return null;
}

/**
 * The two prompts a zero-shot classifier scores a tile against
 * ("Robot Visions": exactly this pair; the negative prompt is what makes
 * the difference score a discriminator instead of a similarity).
 */
export function clipPrompts(keyword) {
  if (arguments.length !== 1 || typeof keyword !== 'string' || !keyword.trim()) {
    fail('solver_keyword_invalid', 'prompt construction needs the instruction keyword');
  }
  return Object.freeze({
    positive: `a photo of a ${clean(keyword)}`,
    negative: 'a photo of something else',
  });
}

/**
 * Which solving route a measured region supports. The region's own
 * geometry decides — never its vendor, never its wording alone.
 *   cells >= 4   -> 'grid'      (per-cell classification + detection)
 *   pointerSurface-> 'point'    (detection on the whole region)
 *   slider       -> 'slider' | 'rotation' (deterministic geometry)
 *   textbox      -> 'text'      (a picture beside a box; the code is evidence, never a guess)
 * Routes are tried in the order the caller lists evidence for; the
 * decision stays one pure function so a fixture can pin it.
 */
export function solverRoute(region) {
  if (arguments.length !== 1 || !region || typeof region !== 'object' || !region.box) {
    fail('solver_region_invalid', 'a route decision needs a measured region');
  }
  if (Array.isArray(region.cells) && region.cells.length >= 4) return { route: 'grid', reason: 'cells' };
  if (region.slider?.rotation === true) {
    return { route: 'rotation', reason: 'rotation slider without a reference is not deterministic' };
  }
  if (region.slider) return { route: 'slider', reason: 'slider' };
  // A box to type into is the challenge, even when the picture beside it is
  // large enough to look like a point-select. The code itself is not invented
  // here: the plan answers only from evidence.characters.
  if (region.textbox) return { route: 'text', reason: 'textbox' };
  if (region.pointerSurface === true) return { route: 'point', reason: 'pointer surface' };
  return { route: 'unsupported', reason: 'no recognizable challenge surface' };
}

/**
 * GRID route, per-cell classification: a cell is selected when its
 * positive-minus-negative similarity reaches the threshold. `scores` is
 * one {positive, negative} pair per cell, in the cells' own order; the
 * returned indices address that order (the 1..N words of the person
 * answer grammar, and the click coordinates the input performer takes).
 */
export function clipCellSelections({ scores, threshold = SOLVER_POLICY.gridFloor } = {}) {
  if (!Array.isArray(scores)) fail('solver_scores_invalid', 'grid selection needs per-cell scores');
  // CAPTCHAAUTOSOLVE1612: one fixed threshold does not carry from grid to grid (a cars grid sat wholly under 0.02 while
  // its car tiles led; another cleared it on every tile). The grid's own split decides: the tiles above the cut that
  // best separates the ranked differences (Otsu: largest between-group variance), and only those over the floor. On
  // 36 hand-labelled real grids this took exact answers from 13 to 20 of 26 on CLIP ViT-L/14 and never lost one on
  // ViT-B/32. `threshold` is that floor; a grid of one tile, or none over the floor, is the empty answer.
  const ranked = [];
  scores.forEach((score, index) => {
    const positive = Number(score?.positive), negative = Number(score?.negative);
    if (Number.isFinite(positive) && Number.isFinite(negative)) ranked.push({ index, difference: positive - negative });
  });
  if (ranked.length < 2) return Object.freeze([]);
  ranked.sort((left, right) => right.difference - left.difference);
  // No spread at all (every tile alike) is no split: the empty answer, not the first tile.
  let cut = 0, spread = 0;
  for (let size = 1; size < ranked.length; size += 1) {
    const top = ranked.slice(0, size), rest = ranked.slice(size);
    const mean = group => group.reduce((sum, entry) => sum + entry.difference, 0) / group.length;
    const between = top.length * rest.length * (mean(top) - mean(rest)) ** 2;
    if (between > spread) { spread = between; cut = size; }
  }
  return Object.freeze(ranked.slice(0, cut).filter(entry => entry.difference > threshold)
    .map(entry => entry.index).sort((left, right) => left - right));
}

/**
 * A detection box (image-pixel coordinates) against the region's cells
 * (page coordinates): the fraction of a cell's area the box covers. The
 * caller shifts detections into page coordinates first (imageToPage).
 */
export function boxCellOverlap(box, cell) {
  if (!box || !cell) return 0;
  const x = Math.max(box.x, cell.x), y = Math.max(box.y, cell.y);
  const right = Math.min(box.x + box.width, cell.x + cell.width);
  const bottom = Math.min(box.y + box.height, cell.y + cell.height);
  if (right <= x || bottom <= y || cell.width <= 0 || cell.height <= 0) return 0;
  return ((right - x) * (bottom - y)) / (cell.width * cell.height);
}

/**
 * GRID route, whole-image detection ("Robot Visions" Type B): select
 * every cell a confident box overlaps by at least the tile fraction.
 * `detections` are page-coordinate boxes already filtered to the
 * keyword by the adapter (the text queries did that).
 */
export function detectionCellSelections({ detections, cells, confidence = SOLVER_POLICY.detectionConfidence,
  tileOverlap = SOLVER_POLICY.tileOverlap } = {}) {
  if (!Array.isArray(detections) || !Array.isArray(cells)) {
    fail('solver_detections_invalid', 'detection mapping needs detections and cells');
  }
  const selected = [];
  cells.forEach((cell, index) => {
    const covered = detections.some(detection => Number(detection?.score) >= confidence
      && boxCellOverlap(detection.box ?? detection, cell) >= tileOverlap);
    if (covered) selected.push(index);
  });
  return Object.freeze(selected);
}

/**
 * POINT route: the best confident detection's box center, in page
 * coordinates — the click. Null when no detection clears the floor.
 */
export function detectionPoint({ detections, box, confidence = SOLVER_POLICY.detectionConfidence } = {}) {
  if (!Array.isArray(detections) || !box) {
    fail('solver_detections_invalid', 'a point answer needs detections and the region box');
  }
  const best = detections
    .filter(detection => Number(detection?.score) >= confidence && detection.box)
    .sort((left, right) => right.score - left.score)[0];
  if (!best) return null;
  const point = center(best.box);
  return inside(point, box) ? point : null;
}

// ---------------------------------------------------------------------------
// Deterministic geometry. All functions take plain gray planes
// (Float32Array, row-major, one sample per pixel) so tests can build
// synthetic images and pin the math without any decoder dependency.

/** RGBA bytes -> luma plane (BT.601), the one conversion every route uses. */
export function toGrayscale(rgba, width, height) {
  if (!(rgba instanceof Uint8Array) && !(rgba instanceof Uint8ClampedArray)) {
    fail('solver_pixels_invalid', 'grayscale conversion needs RGBA bytes');
  }
  if (!Number.isSafeInteger(width) || !Number.isSafeInteger(height) || width < 1 || height < 1
    || rgba.length < width * height * 4) {
    fail('solver_pixels_invalid', 'grayscale conversion needs consistent dimensions');
  }
  const gray = new Float32Array(width * height);
  for (let i = 0, p = 0; i < gray.length; i += 1, p += 4) {
    gray[i] = 0.299 * rgba[p] + 0.587 * rgba[p + 1] + 0.114 * rgba[p + 2];
  }
  return gray;
}

/** Sobel magnitude of a gray plane (borders zeroed — they are not edges). */
export function sobel(gray, width, height) {
  if (!(gray instanceof Float32Array) || !Number.isSafeInteger(width) || !Number.isSafeInteger(height)
    || gray.length < width * height) {
    fail('solver_pixels_invalid', 'an edge map needs a gray plane and consistent dimensions');
  }
  const edges = new Float32Array(width * height);
  for (let y = 1; y < height - 1; y += 1) {
    for (let x = 1; x < width - 1; x += 1) {
      const i = y * width + x;
      const gx = -gray[i - width - 1] - 2 * gray[i - 1] - gray[i + width - 1]
        + gray[i - width + 1] + 2 * gray[i + 1] + gray[i + width + 1];
      const gy = -gray[i - width - 1] - 2 * gray[i - width] - gray[i - width + 1]
        + gray[i + width - 1] + 2 * gray[i + width] + gray[i + width + 1];
      edges[i] = Math.hypot(gx, gy);
    }
  }
  return edges;
}

/**
 * Zero-mean normalized cross-correlation of a template against a search
 * plane, along the x axis, inside a y-band. Returns the best {x, y,
 * score} (the placement of the template's top-left corner) and the
 * candidate count; score is -1 when nothing fit (band or template
 * larger than the plane). One correlation, no pyramid, no early exit:
 * challenge regions are small (a few hundred pixels a side) and the
 * y-band the DOM supplies cuts the search to one row band.
 */
export function matchTemplateX({ plane, template, yBand = null, stepX = 1 } = {}) {
  if (!plane || !template || !(plane.data instanceof Float32Array) || !(template.data instanceof Float32Array)) {
    fail('solver_pixels_invalid', 'a template match needs gray or edge planes');
  }
  const { width: pw, height: ph, data: pd } = plane;
  const { width: tw, height: th, data: td } = template;
  if (tw < 4 || th < 4 || tw > pw || th > ph) return { x: null, y: null, score: -1, candidates: 0 };
  // Template statistics once: sum and sum of squares (zero-mean NCC).
  let tSum = 0, tSqSum = 0;
  for (let i = 0; i < td.length; i += 1) { tSum += td[i]; tSqSum += td[i] * td[i]; }
  const tArea = tw * th;
  const tVar = tSqSum - tSum * tSum / tArea;
  if (tVar <= 0) return { x: null, y: null, score: -1, candidates: 0 };
  const bandTop = yBand === null ? 0 : Math.max(0, Math.round(yBand.y));
  const bandBottom = yBand === null ? ph - th : Math.min(ph - th, Math.round(yBand.y + yBand.height) - th);
  let best = { x: null, y: null, score: -1, candidates: 0 };
  for (let y = bandTop; y <= bandBottom; y += 1) {
    for (let x = 0; x <= pw - tw; x += Math.max(1, stepX)) {
      let wSum = 0, wSqSum = 0, cross = 0;
      for (let ty = 0; ty < th; ty += 1) {
        const row = (y + ty) * pw + x, tRow = ty * tw;
        for (let tx = 0; tx < tw; tx += 1) {
          const w = pd[row + tx], t = td[tRow + tx];
          wSum += w; wSqSum += w * w; cross += w * t;
        }
      }
      const wVar = wSqSum - wSum * wSum / tArea;
      if (wVar <= 0) continue;
      const score = (cross - wSum * tSum / tArea) / Math.sqrt(wVar * tVar);
      best.candidates += 1;
      if (score > best.score) best = { x, y, score: Math.min(1, Math.max(-1, score)), candidates: best.candidates };
    }
  }
  return best;
}

/**
 * The piece's own y-band in the search plane, from the region's
 * measured geometry: the piece sits (page-coordinate) inside the
 * region, at the y the DOM reports for it. `pieceBox` is the piece's
 * page box (often the slider handle's x, the piece element's y); the
 * band is its rows in image space with a margin for the match to
 * breathe.
 */
export function pieceYBand({ region, pieceBox, margin = 6 } = {}) {
  if (!region?.box || !pieceBox) return null;
  return {
    y: Math.max(0, pieceBox.y - region.box.y - margin),
    height: Math.max(4, pieceBox.height + 2 * margin),
  };
}

/**
 * SLIDER route's answer: the drag that carries the piece from where the
 * region measured it to where the correlation found its home. The input
 * performer drags literally from `from` to `to`, so `from` is the piece's
 * own center — the widget families that accept a piece drag move it; a
 * handle-only widget ignores the gesture and the gate's observe-after
 * turns it into a retry, never a wrong answer. Refuses (null) when the
 * match score is under the floor: a wrong drag is worse than no drag.
 */
export function sliderDrag({ region, templateMatch, pieceBox, floor = SOLVER_POLICY.matchScoreFloor } = {}) {
  if (!region?.box || !region.slider || !pieceBox || !Number.isFinite(pieceBox.x)) {
    fail('solver_region_invalid', 'a slider answer needs the region, its slider and the measured piece');
  }
  const match = templateMatch?.score ?? -1;
  if (!(match >= floor)) return null;
  const from = pointInRegion(center(pieceBox), region);
  const to = pointInRegion({
    x: region.box.x + Math.round(templateMatch.x) + pieceBox.width / 2,
    y: from.y,
  }, region);
  return Object.freeze([{ kind: 'progress', from, to }]);
}

/**
 * ROTATION route with a reference: an angle in degrees into the
 * rotation slider's action shape. The angle comes from the caller's
 * annulus correlation (two-image rotation) — pure conversion here.
 */
export function rotationDrag({ region, degrees } = {}) {
  if (!region?.box || !region.slider?.rotation || !Number.isFinite(degrees)) {
    fail('solver_region_invalid', 'a rotation answer needs a rotation slider and an angle');
  }
  const slider = region.slider;
  const min = Number.isFinite(slider.min) ? slider.min : 0;
  const max = Number.isFinite(slider.max) ? slider.max : 360;
  const fraction = Math.min(1, Math.max(0, (degrees - min) / (max - min || 1)));
  const from = pointInRegion(center(slider), region);
  const to = slider.vertical
    ? pointInRegion({ x: from.x, y: slider.y + 1 + (1 - fraction) * (slider.height - 2) }, region)
    : pointInRegion({ x: slider.x + 1 + fraction * (slider.width - 2), y: from.y }, region);
  return Object.freeze([{ kind: 'rotation', from, to }]);
}

function pointInRegion(point, region) {
  if (!inside(point, region.box)) {
    fail('solver_point_outside', 'a computed answer fell outside the verification region');
  }
  return { x: point.x, y: point.y };
}

/**
 * Grid cell crops in IMAGE coordinates: where each page-coordinate cell
 * sits inside the region capture (page minus the region box origin).
 * The adapter crops these from the captured PNG for per-cell
 * classification; bounded and clipped so a half-outside cell yields a
 * partial crop, not a capture error.
 */
export function cellCrops({ cells, box } = {}) {
  if (!Array.isArray(cells) || !box) fail('solver_region_invalid', 'cell crops need cells and the region box');
  return cells.map(cell => {
    const left = Math.max(cell.x, box.x), right = Math.min(cell.x + cell.width, box.x + box.width);
    const top = Math.max(cell.y, box.y), bottom = Math.min(cell.y + cell.height, box.y + box.height);
    return {
      x: Math.round(left - box.x),
      y: Math.round(top - box.y),
      width: Math.max(1, Math.round(right - left)),
      height: Math.max(1, Math.round(bottom - top)),
    };
  });
}

/**
 * The solver's verdict for one attempt, assembled from whatever
 * evidence the adapter gathered for the region's route. Pure: every
 * input is data, every output is the action list the CHALLENGEVIEW20
 * input performer takes (or a named refusal the gate can journal and
 * the retry policy can act on).
 *   evidence.clipCells   [{positive, negative}] per cell   -> grid route
 *   evidence.detections  [{score, box}] page coordinates   -> grid/point
 *   evidence.templateMatch {x, y, score} + pieceX          -> slider
 *   evidence.rotationDegress                            -> rotation
 *   evidence.imageToPage {dx, dy} shifts detection boxes when the
 *   adapter works in image coordinates (the default: page = image + d).
 */
export function solverPlan({ region, evidence = {} } = {}) {
  if (arguments.length < 1 || arguments.length > 2) fail('solver_plan_invalid', 'solverPlan takes a region and evidence');
  if (!region || typeof region !== 'object' || !region.box) {
    fail('solver_region_invalid', 'a solver plan needs a measured region');
  }
  const decision = solverRoute(region);
  const keyword = instructionKeyword(region.instructions ?? '');
  if (decision.route === 'grid') {
    const cells = region.cells;
    if (Array.isArray(evidence.clipCells) && evidence.clipCells.length === cells.length) {
      const selected = clipCellSelections({ scores: evidence.clipCells });
      if (selected.length === 0) {
        // Nothing matched: the honest grid answer is "no cells", which
        // is the verify action alone — many widgets accept it and some
        // challenges are deliberately empty.
        const verify = region.submit ? [{ kind: 'verify', ...pointInRegion(center(region.submit), region) }] : null;
        return verdict(verify, 'clip-empty', keyword);
      }
      return verdict(selected.map(index => ({ kind: 'cell', ...pointInRegion(center(cells[index]), region) }))
        .concat(region.submit ? [{ kind: 'verify', ...pointInRegion(center(region.submit), region) }] : []),
      'clip', keyword);
    }
    if (Array.isArray(evidence.detections)) {
      const detections = shiftDetections(evidence);
      const selected = detectionCellSelections({ detections, cells });
      if (selected.length === 0) return verdict(null, 'no-detection', keyword);
      return verdict(selected.map(index => ({ kind: 'cell', ...pointInRegion(center(cells[index]), region) }))
        .concat(region.submit ? [{ kind: 'verify', ...pointInRegion(center(region.submit), region) }] : []),
      'detection', keyword);
    }
    return verdict(null, 'grid-evidence-missing', keyword);
  }
  if (decision.route === 'point') {
    if (!Array.isArray(evidence.detections)) return verdict(null, 'point-evidence-missing', keyword);
    const point = detectionPoint({ detections: shiftDetections(evidence), box: region.box });
    if (point === null) return verdict(null, 'no-detection', keyword);
    const actions = [{ kind: 'point', ...pointInRegion(point, region) }];
    return verdict(actions, 'detection', keyword);
  }
  if (decision.route === 'slider') {
    if (!evidence.templateMatch || !evidence.pieceBox) return verdict(null, 'slider-evidence-missing', keyword);
    const drag = sliderDrag({ region, templateMatch: evidence.templateMatch, pieceBox: evidence.pieceBox });
    return verdict(drag, drag === null ? 'match-below-floor' : 'template', keyword);
  }
  if (decision.route === 'rotation') {
    if (!Number.isFinite(evidence.rotationDegrees)) return verdict(null, 'rotation-evidence-missing', keyword);
    return verdict(rotationDrag({ region, degrees: evidence.rotationDegrees }), 'rotation', keyword);
  }
  if (decision.route === 'text') {
    // The code is typed, not journaled: method stays the route name. A typed
    // check's performer accepts one text action and rejects a following click.
    const characters = evidence.characters;
    if (typeof characters !== 'string' || !/^[A-Za-z0-9]{3,12}$/u.test(characters)) {
      return verdict(null, 'text-evidence-missing', keyword);
    }
    const actions = [{ kind: 'text', ...pointInRegion(center(region.textbox), region), text: characters }];
    if (region.submit && !region.checkKey && region.typed !== true) {
      actions.push({ kind: 'verify', ...pointInRegion(center(region.submit), region) });
    }
    return verdict(actions, 'text', keyword);
  }
  return verdict(null, decision.reason, keyword);
}

function shiftDetections(evidence) {
  const { dx = 0, dy = 0 } = evidence.imageToPage ?? {};
  return evidence.detections.map(detection => detection.box
    ? { ...detection, box: { ...detection.box, x: detection.box.x + dx, y: detection.box.y + dy } }
    : { ...detection, x: detection.x + dx, y: detection.y + dy });
}

function verdict(actions, method, keyword) {
  return Object.freeze({
    schema: SOLVER_SCHEMA,
    actions: actions === null ? Object.freeze([]) : Object.freeze(actions),
    answered: actions !== null && actions.length > 0,
    method, keyword,
  });
}
