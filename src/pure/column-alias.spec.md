# column-alias — FC-0083

`columnAlias(input)` takes and returns plain JSON. It has no I/O, DOM, clock,
network, or retained state. The JSON vectors are the cross-language contract
(JavaScript now; Rust later). Invalid, incomplete, ambiguous, or exhausted input
returns `null`. The helper infers evidence; its caller decides whether a complete
miss permits a retry and binds that retry to the observed controls.

## Input and output

Input:

```
{
  phrase, operation: "clickPhrase" | "check" | "sort", budgetSteps?,
  arrays: [{ records: [object], cut?, complete?,
             fields?: { fieldName: { private?, unit?, scale?, locale? } } }],
  tables: [{ id, document, frame, current: true, complete: true, stale?,
             columns: [{ name, synthetic?, private?, unit?, scale?, locale? }],
             rows: [{ cells: [{ text, complete: true, rounded?, masked?, truncated?, placeholder?, skeleton? }] }],
             retainedRows?: [same row shape, full bounded observation] }]
}
```

Output:

```
{
  alias: { said, column, inferred: "matching shown rows" },
  phrase, tableId, tableIndex, document, frame, columnIndex, direction?
}
```

`said` is the exact caller span; `column` is the vouched displayed header with
layout whitespace folded. `phrase` changes only that span. Indexes and document /
frame / table identities are internal binding information, not reply provenance.
`direction` is `asc` or `desc` only when explicitly present. No record field name,
value, URL, or nested path is added to `alias`.

## Evidence

1. Identify rows independently for each possible field and column. Other eligible
   displayed headers must equal record key names after NFKC case folding and token
   separation. Every such identity cell must exactly agree, and each displayed row
   must identify exactly one record. No record may identify two displayed rows.
   The proposed field and proposed column are excluded from this pairing. Row order
   is never pairing evidence. All observed evidence rows must be covered; retained records
   outside those rows are allowed only when they do not duplicate an identity.
   After a unique binding is inferred, every supplied retained row that identifies
   exactly one record through the same independent named columns, has a complete
   candidate cell, and has an available source scalar is checked for comparability
   under R3/R3a. Only a comparable differing pair contradicts the binding, returning
   the closed internal code `contradicted`; no candidate is returned or acted on.
   Missing, ambiguous or incomplete identities, unavailable/unsupported source
   values and incomplete/rounded/masked/truncated/placeholder/skeleton cells are
   skipped. Empty text, `—`, `–`, `-`, `N/A`, `n/a`, `NA`, `null`, `Loading`,
   `Loading…`, `…`, `TBD` and `Pending` are unavailable on either side (layout
   whitespace folded, token comparison case insensitive). They cannot establish
   inference evidence either.
   A quantity contains only a number after removing at most one recognized
   currency mark (symbol or ISO code), one scale (`K`, `M`, `B`, `thousand`,
   `million`, `billion`, `bn`, `mn`) and one percent sign. R3b adds the localized
   scales `Tsd`, `Tausend`, `Mio`, `Millionen`, `Mrd`, `Milliarde`, `Milliarden`,
   `Md`, `Mds`, `millions`, `milliard`, `milliards`, `mil`, `millón`, `millones`,
   `mil millones` and `MM`; all scales are case-insensitive, with an optional
   trailing period. The number may have a sign, valid grouping, a dot or comma
   decimal (including the existing de-DE/fr-FR grouped forms), or negative
   parentheses. These numeric forms are recognized without interpreting a locale
   or amount. Recognition is not conversion: R3/R3a equality still controls
   amounts and notation. Any
   residual category/unit words or duplicate decorations make the value TEXT.
   Thus `3D Printers`, `4K Monitors`, `7 Eleven`, `2-Day Shipping` and `100% Cotton`
   are TEXT, as are `225510 grams` and `225.51 kilograms` (R3b supersedes their
   former unit skips). `$18.0B`, `€560.03`, `12%`, `(1,200)`, `3.4 million`,
   `1,5 Mio. €`, `2 Mrd.`, `3,4 millions €` and `12 millones` are quantities.
   `0,00022551 Millionen €` retains its fix-2 quantity skip against `225.51`.
   Any pair containing TEXT compares by R3 exact equality, folding layout
   whitespace only; a difference is counterevidence. Only two quantities whose
   currency, scale or percent cannot be reconciled under R3a are incomparable.
   Numeric strings still cannot acquire implicit currency units. A foreign
   retained currency mark is skipped only for a quantity pair, without changing
   the inferred sample's mark. Existing explicit-metadata equality remains in
   force. Skipped pairs never add evidence or stop later comparable checks. The
   candidate field/column never supplies identity. When `retainedRows` is absent,
   all supplied rows already participated in inference.
2. Candidate cells must be complete and nonempty, and every accepted record / row
   pair must agree. At least two distinct informative values are required. Booleans,
   boolean words, and an evidence set consisting solely of zeroes and ones abstain.
   Constant-only evidence abstains.
3. Exactly one eligible column may agree with the field, and exactly one eligible
   field may agree with that column. This reverse check includes other fields the
   caller did not name, including a field already named by the displayed header.
   Both checks reuse the candidate's independently established row pairs, even
   when a rival mapping cannot establish its own pairs because a named identity
   column conflicts. Separate candidate-pairing checks also remain in force.
   More than one independently paired array / table binding for the requested field
   abstains, even if values happen to be identical. Conflicting values do not make
   a second independently identified binding disappear. Different frames and
   documents are distinct bindings; no first-array or first-table preference exists.
4. Synthetic columns (explicit flag, obvious ordinal header including Rank and
   Position, or a complete distinct consecutive nonnegative integer set under any
   header, including paginated offsets), private source or
   displayed names / flags, masked cells, ellipses, prefixes, rounded cells, and
   reader-truncated cells are excluded. The ordinal-set check also rejects those
   sets in a different displayed order: record ordering is not proof of a changed
   page ordering. Private names retain PRIVATE_COLUMN's letter boundaries, so a
   numeric suffix such as PIN2 remains excluded. A single masking glyph (for
   example *1234 or •1234) is already incomplete evidence. Source values must
   also be complete scalar values. Retained source
   strings at 200 characters or longer abstain, because the response reader can clip
   them at 200 without a per-value marker; this applies to identities as well as
   target values. No nested object or array is scalar evidence. Stale / incomplete table
   observations and cut / explicitly incomplete record arrays abstain entirely.
5. Text equality folds layout whitespace only, preserving case, leading zeroes,
   currency and percent signs. Numeric equality accepts strict finite decimal
   values and removes only trailing fractional zeroes. It rejects unsafe integer
   numbers, exponent forms, leading zeroes, and locale guesses. `$100` is not
   `€100`; `10%` is not `10`; `001` is not `1`. Exact date text is allowed; date
   parsing, timezone and granularity inference are deliberately absent.
   Exact matching currency or percent text still requires distinct amounts:
   trailing fractional zeroes do not create informative variation. This check
   collapses notation or unit-mark changes as well, including bare versus
   decorated decimals, and never relaxes exact pair equality.
6. R3a: a raw JSON number can match a single leading or trailing $, €, £, ¥,
   or supported ISO currency code with comma groups of three and a dot decimal.
   Strip only that mark and valid grouping; compare canonical decimal digit
   strings exactly, removing only trailing fractional zeroes. No rounding,
   scale guess, conversion, or floating-point tolerance. `$100` does not match
   raw 100.5; a nonzero final digit can never be dropped. At least two distinct
   informative amounts and all the independent pairing bars above still apply.
   Different currency marks in the inference sample abstain, including different
   marks with otherwise matching amounts. Later retained quantity pairs with a
   different mark are incomparable and skipped. Numeric strings do not acquire implicit units.
   When metadata is supplied, both sides must still explicitly agree on unit,
   positive scale and supported locale; the existing USD/EUR/GBP/CAD/AUD and
   en-US/en-GB/de-DE/fr-FR path remains. Metadata conflicts cannot be bypassed
   by the metadata-free rule. Exact matching currency strings need no conversion.

## One column-reference span

Field names and phrase spans match by whole Unicode letter / number tokens with
NFKC case folding. Separators may differ; substrings and singularization do not
match. Exactly one field span may occur. Repeated and overlapping spans abstain,
including overlapping different field names. There is no longest-match preference
or cascading substitution.

The allowed position is a bare column reference; a reference preceded by `column`
or `the column`; a `sort [table] by [direction]` or `sort [table] direction by`
reference; and, for `check`, a `check`, `select`, or `show [the] column` reference.
The optional suffix is `column`, an explicit ascending / descending / asc / desc
direction, or both. Sort resolution requires exactly one explicit direction.
For sort only, exactly one leading `-` touching a bare reference supplies
`desc`, as in `-Ledger Amount`. A reverse mark plus a direction word, a doubled
mark, a separated mark, or a mark inside a sort phrase abstains. The replacement
preserves the mark; `said` contains only the caller's field span.
Click and check keep their existing grammar and may omit direction. More than one direction abstains. Other action
prose such as `Delete Award Amount` or `Learn about Award Amount` is not a column
position. Caller bytes outside the chosen span are preserved.

## Bounds and caller duties

At most 4 arrays, 4 tables, 128 records per array, 50 evidence rows and 100
optional retained rows per table, 48 columns, 64 record keys, 512 characters per cell, 100 per field / header / table id,
and 400 per phrase. Oversize input abstains rather than sampling it. The deterministic
work budget defaults to 100000 steps and is capped there. Zero, negative, fractional,
nonfinite or exhausted budgets abstain. Steps include input scans, phrase matching,
pairing and cell comparisons; there is no elapsed-time check in this pure rule.
Columns are normalized once in a single pass; record lookup indexes identify rows
without scanning every record for every field/column/row combination. The requested
field's candidates share cached independent pairings, and both-way uniqueness
reuses those normalized cells and pairs. The 100000-step ceiling is unchanged.
The surface reader supplies at most 50 evidence rows from a bounded 100-row DOM
snapshot. It also supplies the full retained rows for contradiction checking
before returning a binding; full membership still proves freshness and sort
permutations, so a sorted first-50 subset may change without losing that proof.
The selected binding builds exact equality indexes over its independent identity
columns, using fixed-size masks for at most 128 records. Building those indexes
costs O(records * identity columns); checking the retained rows costs
O(retained rows * identity columns), linear in retained rows under the 48-column
cap. No row-by-record scan or second inference is performed. Validation, index
construction and each retained identity/target comparison spend from the same
100000-step budget; exhaustion still returns `bounds`. A 48-column / 100-retained-row /
64-field positive control and its last-row contradiction both fit that ceiling.
`columnAliasOrder` uses the same R3a digits and consistent currency mark for exact
numeric ordering (scaled integers, never lexical currency order).

An optional internal `onAbstain` callback receives only `bounds`, `evidence` or `contradicted` on
null; it does not change result JSON. The owner journals the closed stage codes
`withheld`, `spare`, `unread`, `observe`, `evidence`, `bounds`, `contradicted`, `reading`. No page
text, field value, URL, or diagnostic code is added to the agent reply.

The caller must enforce `dataWithheld()` before reading retained records, retain
credential filtering, provide fresh complete scoped observations, and derive the
step budget from the operation's remaining duration. The caller must gate on a
complete ordinary miss, preserve the original command, bind retry candidates to
this document / frame / table / column, enforce ambiguity irrespective of `pick`,
and preserve cancellation, delivered-input accounting and actual sort verification.
`namedByColumns` and extraction output are outside this helper and remain unchanged.
