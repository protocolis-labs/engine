// COMMITNEAR34 (FC-0303): a commit-type phrase names only a control whose accessible name — the one the BROWSER
// computes (CDP Accessibility), never one put together from the page's attributes — is the phrase.
// - Destructive and financial verbs (delete, remove, pay, buy, purchase, transfer, place order), confirm and publish,
//   and every localised verb in the table: the control's FULL normalised name equals the phrase. No object is added.
// - send, submit and post, said alone, may add one benign object of their own list (send: message, reply, comment;
//   submit: form, answer; post: comment, reply, message). Anything else ("Send payment", "Send money") is refused.
// - Any object or quantity the agent wrote stays: "Delete account" names only a control named "Delete account".
// - A cut phrase ("Delete message..." / "…") never names a control, and a control whose name is cut ("Delete…")
//   is never named by a commit phrase: its name is incomplete.
// - A leading action verb is no part of the phrase: "click Send" is "Send" (before a command of two words at most).
// Normalising: the one name form (src/pure/control-name.mjs, ONE NAME FORM 0.10.5) on BOTH sides, the phrase and the
// name, after NFKC: format characters (\p{Cf}: zero widths, joiners, bidi marks, BOM) are removed, every kind of space
// is a space, and a trailing key chord in brackets made only of key names and modifiers ("(Ctrl+Enter)", "(⌘↩)",
// "(Enter)") is the name's hint, no word of it — "(Enter account)" is no chord; then case, spacing and punctuation.
// So the label describe prints ("Send (⌘Enter)" with its bidi marks), its plain spelling and the bare "Send" name the
// same control, and "the whole name" is the whole name in that form.
// Localised verbs covered: Spanish, Portuguese, French, German, Italian, Dutch and Polish for send, submit, delete,
// remove, pay, buy, confirm, publish and transfer; other languages and scripts are not covered (they keep main's
// matching).
// Pure and self-contained (no imports, no globals): its source holds controlName's own (withControlName).
import { withControlName } from './control-name.mjs';

export const commitPhraseRule = withControlName(function commitPhraseRule(input = {}) {
  const controlName = __APC_CONTROL_NAME__;
  const STRICT = new Set(['delete', 'remove', 'pay', 'buy', 'purchase', 'transfer', 'confirm', 'publish',
    // Localised (strict: no object is added to any of them).
    'enviar', 'envie', 'envía', 'senden', 'absenden', 'versenden', 'envoyer', 'inviare', 'invia', 'verzenden', 'versturen',
    'verstuur', 'wyślij', 'einreichen', 'soumettre', 'supprimer', 'löschen', 'eliminar', 'borrar', 'excluir', 'elimina',
    'cancella', 'verwijderen', 'usuń', 'entfernen', 'retirer', 'quitar', 'remover', 'rimuovi', 'pagar', 'bezahlen',
    'zahlen', 'payer', 'paga', 'betalen', 'zapłać', 'comprar', 'kaufen', 'acheter', 'acquista', 'kopen', 'kup',
    'confirmar', 'bestätigen', 'confirmer', 'conferma', 'bevestigen', 'potwierdź', 'publicar', 'veröffentlichen',
    'publier', 'pubblica', 'publiceren', 'opublikuj', 'transferir', 'überweisen', 'transférer', 'trasferisci']);
  // Said alone, these may add one object of their own, none of them a payment, an account or a quantity.
  const BENIGN = { send: ['message', 'reply', 'comment'], submit: ['form', 'answer'], post: ['comment', 'reply', 'message'] };
  // Words a person says before the verb of a confirmation ("Yes, delete").
  const LEAD = new Set(['yes', 'ok', 'okay']);
  // The one name form (format characters out, every space a space, a trailing key chord the hint), after NFKC.
  const formed = value => controlName(`${value ?? ''}`.normalize('NFKC'));
  const plain = value => formed(value).name;
  const clean = value => plain(value).toLowerCase();
  // A hint the agent wrote must be the control's own (main, 19 Nov 18:43Z, 1b); words without one name any hint.
  // (H14: in the chord's one spelling, controlChord's.)
  const hintOf = value => controlName(`${value ?? ''}`.normalize('NFKC'), true).chord ?? null;
  const words = value => clean(value).match(/[\p{L}\p{N}]+/gu) ?? [];
  // A leading action verb ("click Send", "press on Delete") is how the agent said it, not a word of the control's —
  // when what follows is a short command (two words at most, or "place your order"); a longer name that starts with
  // one ("Click Send to send") is a control's own name and stays whole.
  // (Read in the one text form: the hint the agent wrote stays with the words it said.)
  const said = phrase => {
    const whole = formed(phrase).text;
    const rest = whole.replace(/^\s*(?:click|press|tap|hit)(?:\s+on)?\s+(?=\S)/iu, '');
    if (rest === whole) return whole;
    const left = words(rest);
    return left.length <= 2 || (left.length === 3 && left[0] === 'place' && left[2] === 'order') ? rest : whole;
  };
  const verbAt = asked => (LEAD.has(asked[0]) ? 1 : 0);
  const commit = phrase => {
    const asked = words(said(phrase));
    const verb = asked[verbAt(asked)];
    const next = asked.slice(verbAt(asked) + 1, verbAt(asked) + 3);
    return STRICT.has(verb) || Object.hasOwn(BENIGN, verb)
      || (verb === 'place' && (next[0] === 'order' || (['your', 'the', 'my'].includes(next[0]) && next[1] === 'order')));
  };
  // A name a submit may never press unnamed: any commit name but a bare send/submit/post or one with its own benign
  // object ("Send", "Send message"); "Send payment", "Delete account", "Pay now", "Confirm" are all such names.
  const strict = phrase => {
    const asked = words(said(phrase));
    const at = verbAt(asked), verb = asked[at];
    const benign = Object.hasOwn(BENIGN, verb) && (asked.length === at + 1 || (asked.length === at + 2 && BENIGN[verb].includes(asked[at + 1])));
    return commit(phrase) && !benign;
  };
  if (input.op === 'commit') return { commit: commit(input.phrase) };
  if (input.op === 'strict') return { strict: strict(input.phrase) };
  // The phrase as the control path matches it: a commit phrase without its leading action verb.
  if (input.op === 'phrase') {
    const stripped = said(input.phrase).trim();
    return { commit: commit(input.phrase), phrase: commit(input.phrase) ? stripped : `${input.phrase ?? ''}` };
  }
  if (input.op === 'exact') {
    const phrase = said(input.phrase);
    // A cut phrase names nothing. A name (and a phrase) is read in order: in the one name form (format characters,
    // spaces, its trailing key chord dropped), then tested for a cut ("Delete… (Ctrl+Enter)" is cut), then parsed into words.
    if (/(?:\.\.\.|…)\s*$/u.test(plain(phrase))) return { exact: false };
    const nameText = clean(input.name);
    if (/(?:\.\.\.|…)$/u.test(nameText)) return { exact: false };
    const wrote = hintOf(phrase);
    if (wrote !== null && wrote !== hintOf(input.name)) return { exact: false };
    const asked = words(phrase);
    const named = words(nameText);
    if (asked.length === 0) return { exact: false };
    if (named.length === asked.length && asked.every((word, at) => named[at] === word)) return { exact: true };
    const at = verbAt(asked);
    const benign = Object.hasOwn(BENIGN, asked[at]) && asked.length === at + 1 ? BENIGN[asked[at]] : null;
    return { exact: benign !== null && named.length === asked.length + 1 && asked.every((word, index) => named[index] === word)
      && benign.includes(named.at(-1)) };
  }
  return { error: 'unknown_op' };
});
