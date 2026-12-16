# finish-qualifier: the task's qualifier, one more finding of the one push (C4.3)

Pure module (`src/pure/finish-qualifier.mjs`). No DOM, no I/O, no globals, no clock.

## Why (15 Nov 2026, L104S m2wl-19 AS)
The task named "economy class". The run answered a class-free passage (23 kg per piece, 32 kg at most) from a
guidelines accordion. The finish verified those words as shown and the run ended; the Economy fare table, under its
"Economy Class" tab, was never shown.

## The rule (main's condition)
The qualifier is NOT a check with a memory of its own. It is ONE MORE FINDING of the task's ONE push, the check
`qualifier` in `src/pure/finish-push.mjs`'s closed list. The owner's wrapper (FINISHQUALIFIER, owner.mjs) acts as follows:
- **The task's push is unspent and the finish is accepted:** the finish is turned back ONCE with the line. This is the
  push, and it is then spent.
- **The push is unspent and another check is turning this finish back:** the line joins that same push.
- **The push is spent:** the line is at most stated on the accepted reply (`qualifier.stated`).
- **No task is bound:** nothing.

## qualifierCue(text) -> { word, noun } | null
- **The closed list** `QUALIFIER_NOUNS`: class, section, tab, category, cabin, fare, tier, plan, edition, version,
  department (each also as its plural).
- **The qualifier word:** the word just before the first such noun. It must be at least 3 letters and not an article,
  pronoun, preposition, ordinal or "top" or "all".
- **Known limit, named in the shape ledger:** a qualifier said any other way ("the Economy fares", "under Travel") is not
  found.
- **Precedence:** when the agent's stated conditions arrive (C3), a STATED qualifier takes precedence over this list.

## qualifierSaid(word, text) -> boolean
The word is said whole (no letter or digit on either side), in any case.

## qualifierLine({ cue, place }) -> string | null
`place` is `{ text, kind }`, where `kind` is heading, tab, header, caption or nav. The line names the word, its noun, where
the page shows it, and a ready `find` of that place's text (cut to 80 characters).
