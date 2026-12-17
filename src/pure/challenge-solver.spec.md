# challenge-solver: the engine's own complex-challenge solving

Pure module (`src/pure/challenge-solver.mjs`): no I/O, no globals, no clock, no model calls. Model
outputs (CLIP similarities, OWL detections) arrive as plain data; the browser side is
CHALLENGEVIEW20's. The tests in `tests/challenge-solver.test.mjs` pin every rule on synthetic
images and fixture regions. The gate's bounded retry (`browser-kernel-challenge-gate.mjs`) turns
per-attempt accuracy into per-session reliability; this module is one attempt.

## Why (19 Nov 2026, CAPTCHASOLVER)

The captcha class had zero active handling: every complex challenge stopped the session at once
(`captcha_unsolved`). The owner asked for the engine to solve complex captchas itself, silently,
before any person-handoff offer — gated by a person's setting so nothing changes for anyone who
does not turn it on.

Evidence, verified against sources (research reports 2026-11-17/19, all fetched live):

- A fully local, dependency-clean stack exists: `@huggingface/transformers` 4.3.2 (Apache-2.0) +
  `onnxruntime-node` (MIT) + sharp, offline once models are on disk. CLIP ViT-B/32 q8
  (`Xenova/clip-vit-base-patch32`, MIT, 154 MB, 17 ms/image) and OWL-ViT b32 q8
  (`Xenova/owlvit-base-patch32`, Apache-2.0, 155 MB, 184 ms) cover the two model routes.
- "Robot Visions" (arXiv 2609.18518, ISC 2026): grids via per-tile zero-shot
  (sim("a photo of a {kw}") − sim("a photo of something else") ≥ threshold; ViT-B/32 ≈ 0.02) or
  whole-image detection (conf ≥ 0.5, box→cell when overlap ≥ 10% of the tile's area); point-select
  via best-box center; per-session 92.6% *with a bounded retry loop* — the loop, not per-tile
  accuracy, is the reliability multiplier.
- Jigsaw/rotation geometry is deterministic and needs no model: Sobel edge maps + zero-mean
  normalized cross-correlation of the piece against the background in the piece's own y-band
  (90–99% reported by the literature on that class). Rotation without a reference image has no
  deterministic solver and is refused.
- Avoided: YOLOv8 (AGPL), hcaptcha-challenger assets (GPL-3.0/unclear, 553 assets 4.78 GB),
  SigLIP2 (broken in transformers.js), MobileCLIP official weights (license unclear).

The solver is additive hardening under
`STEALTH_AND_CHALLENGE_SUBSTRATE_DIRECTIVE.md`: a new `handling` tool for a class that had none;
the avoidance/patience/dwell paths for simple challenges are untouched.

## The setting

`engine.challenge.autoSolve`: `on` (default; absent means on — owner, 19 Nov 2026) or `off`.
On: the gate hands captcha-class stops to the solver port before finishing; off: the stop is
exactly as
today. A person's setting, in the `Person and consent` group beside its parent
`engine.challenge`.

## Routes

`solverRoute(region)`: the region's own measured geometry decides, never the vendor or wording.
`cells ≥ 4` → grid; `slider` (rotation flag) → slider/rotation; a text box → text (a picture
beside a box, including when that picture is large enough to look like a point-select);
`pointerSurface` → point; nothing recognizable → unsupported (refused, journaled, retried while
attempts remain and the window has not closed).

## Ops

- `instructionKeyword(instructions)` → keyword | null. The noun phrase the challenge's own words
  name ("select all images containing a bus" → "bus"). The object may be the rest of the verb's
  line or the next line; a following clause ("if there are none, click skip") and a button label
  are not the thing. Lowercased, punctuation stripped; stop-words (image/square/tile/…) rejected.
  Site-neutral by construction.
- `clipPrompts(keyword)` → `{positive, negative}` — the two prompts of the per-tile
  discriminator.
- `clipCellSelections({scores, threshold})` → selected cell indices; a cell counts when
  positive − negative ≥ threshold. Empty selection is a valid answer (deliberately empty
  challenges exist): the verify action alone.
- `detectionCellSelections({detections, cells, confidence, tileOverlap})` → selected cell
  indices; a box selects the cells it covers by at least the tile fraction.
- `detectionPoint({detections, box, confidence})` → the best confident box's center in page
  coordinates, or null. The click.
- `toGrayscale(rgba, width, height)` → BT.601 luma plane; `sobel(gray, width, height)` →
  magnitude plane (borders zeroed). The geometry routes' only image conversion.
- `matchTemplateX({plane, template, yBand, stepX})` → `{x, y, score, candidates}`. Zero-mean NCC
  of the template over the plane, x-axis search inside the y-band (the DOM knows where the piece
  sits vertically). `score` −1 when nothing fits (template larger than the plane, empty band,
  flat template).
- `pieceYBand({region, pieceBox, margin})` → the piece's rows in image space, ± margin.
- `sliderDrag({region, templateMatch, pieceBox, floor})` → `[{kind:'progress', from, to}]`
  in the input performer's action shape: `from` is the piece's own measured center (the
  performer drags literally), `to` the matched home's center at the piece's y. In-region
  validated; null below the floor — a wrong drag is worse than no drag.
- `rotationDrag({region, degrees})` → `[{kind:'rotation', from, to}]` from the slider's
  min/max; the angle itself comes from the caller's annulus correlation (two-image case).
- `cellCrops({cells, box})` → each cell's rectangle in image coordinates (page − region origin),
  clipped: the adapter crops these from the capture for per-cell classification.
- `solverPlan({region, evidence})` → `{schema, actions, answered, method, keyword}` — one
  attempt's verdict. Evidence keys per route: `clipCells` (grid, per-cell scores),
  `detections` (grid/point; image coordinates, shifted by `imageToPage` when given),
  `templateMatch` + `pieceBox` (slider), `rotationDegrees` (rotation), `characters` (text: the
  code read from the picture, 3–12 letters or digits, never invented here). Emits actions in the
  `parseAnswer` grammar the CHALLENGEVIEW20 input performer already takes; refusals are named
  (`grid-evidence-missing`, `match-below-floor`, …) so the gate can journal and the retry policy
  can act. Never vendor, never site names.

## Constants

`SOLVER_POLICY`: 3 attempts (`maxAttempts`) per captcha arrival, 18 s per attempt
(`attemptBudgetMs`), per-tile threshold 0.02, detection confidence 0.5, tile overlap 0.10,
template floor 0.55. Each a starting value from a measured source, not an optimum; the retry loop
covers their slack.

## Failure words (shared)

`solver_*` codes via `ChallengeSolverError`; the module never fabricates evidence — an absent
input is a named refusal, not a guess.
