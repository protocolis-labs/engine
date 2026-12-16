// HIDDENMARKS01431 (6 Dec 2026). THE ONE RULE FOR TEXT THAT IS COMPARED.
//
// The owner, on a real miss (a number a page wrapped in invisible direction marks could not be clicked by its own digits):
// "we need durable, thorough, methodical, generic solutions that don't cause whack-a-mole effects."
//
// THE FORM. Where the engine compares page text with the words an agent, the owner or a task gives, each side is put in
// ONE form first:
//   1. Unicode NFKC (as before), then
//   2. every FORMAT character removed (general category Cf): the direction marks, embeddings, overrides and isolates
//      (U+200E, U+200F, U+061C, U+202A to U+202E, U+2066 to U+2069), the zero-width space, joiner and non-joiner (U+200B to
//      U+200D), the word joiner (U+2060), the byte-order mark (U+FEFF), the soft hyphen (U+00AD), and the rest of Cf.
//      A person sees none of them, and a page may put them anywhere.
// What a helper does after that (case, spaces, punctuation) is its own, as before.
//
// NEVER put in this form: a value that is typed into a page or released from the vault, and the read-back that checks it
// was written (compared as they are); text that is shown or returned as the page's own; a spelling that is stored or
// hashed. The form is for the comparison alone.
//
// ONE SPELLING. A page function is handed to the page as its own source and can import nothing, so the rule is written,
// character for character, directly after the normalisation call it belongs to, in page functions and in the engine alike:
//     text.normalize('NFKC').replace(/\p{Cf}+/gu, '')
// (COMPARED_STEP below; inside source that is itself kept as text, the same with the backslash written as that text writes
// its own).
//
// WHERE IT STANDS TODAY, and why not everywhere. The engine's control names never needed it: the one name form
// (src/pure/control-name.mjs) already drops these characters, so a button, a link, a field, an option are found through
// them. The lanes below compared in their own form and missed; each carries the step now, with BOTH sides of its
// comparisons read and the text it hands back left as the page writes it:
//   the press on words no control says   unmarkedPhraseTargetsInDocument (src/browser-page-surface-actions.mjs)
//   waitFor's text                       textShown (src/browser-kernel-playwright-runtime.mjs)
//   the finish's shown check             a value GIVEN with these characters in it (copied out of a page) is looked for as
//                                        given first, as before; where the page does not write it so, its first
//                                        candidate is the same words without them (the owner program)
//   the secret classifier                the names a private box is known by (src/browser-kernel-surface-model.mjs,
//                                        secretDisplayContractSource): read in the form AND as before (a character as a
//                                        space), either reading that names a private thing decides: never less than before
//   describe {query}                     the query and the names it narrows: the page's reader (gatherSurfaceFacts), the
//                                        host's narrowing and the key facts (src/browser-page-surface-actions.mjs)
//   read, find, describe {frame}         the frame asked for and the frames' names (the runtime; resolveFrameIdentity)
//   a select chosen by meaning           src/pure/select-option-match.mjs (`fold`, and the labels that state a meaning)
//   find {near}                          src/find-near.mjs
//   the finish's date edges              the block of text a number's edges are read in ("15 December" is not the answer's
//                                        "5 December"): FINISHDATE01431's reader, the page's half (overlaysInDocument, an
//                                        answer said in pieces) and the owner's (numbersHeld); since 0.10.14.31.5
// and the named-click lane's sieve of the words asked (src/browser-page-named-click.mjs).
// Writing the step after every normalisation call at once was tried and read by three independent readers (6 Dec 2026):
// of 332 calls, 10 fed a comparison whose other side was not in the form, and 11 changed text that is returned as the
// page's own, typed or kept. So every other call stands on the reviewed list (tests/helpers/compared-text-plain.mjs) with
// its reason; the ones that compare page text with given words in the base's form are marked `not-yet`: the worklist.
// A call leaves that list only with both sides of its comparisons read and a case in the matrix
// (tests/hiddenmarks-01431-matrix-real.test.mjs: every op that takes words, on a page with each kind of these characters
// and with given words that carry them).
//
// THE GUARD (tests/compared-text-guard.test.mjs) freezes CALL SITES, not comparisons: every normalisation call of the
// source carries the step or stands on the reviewed list with its reason; private invisible-character rules and
// whitespace folds that never normalise are frozen by count (tests/helpers/compared-text-other-folds.mjs); and the uses
// of the helpers of the lanes above are frozen by count (tests/helpers/compared-text-callers.mjs), so a new comparison
// written through one of them is seen. A comparison written through a `not-yet` helper, or with no normalisation at all,
// is NOT seen by the guard: the matrix is what holds the property.
//
// Known and left: thirteen Cf characters that draw something (the Arabic number signs U+0600 to U+0605, U+06DD, U+070F,
// U+0890, U+0891, U+08E2, and the Kaithi number signs) are dropped too; a zero-width joiner or non-joiner that changes how
// letters join is dropped FOR THE COMPARISON only (never from text that is shown or returned); invisible characters that
// are not Cf (the variation selectors, the combining grapheme joiner, the Hangul fillers) are kept, as NFKC keeps them.
export const COMPARED_STEP = ".replace(/\\p{Cf}+/gu, '')";
/** Text as it is compared: NFKC, no format characters. For code that can import (the engine's own side). */
export const comparedText = value => `${value ?? ''}`.normalize('NFKC').replace(/\p{Cf}+/gu, '');
