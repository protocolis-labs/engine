# structural-view: a text structural view from producer JSON

Pure module (`src/pure/structural-view.mjs`): no DOM, I/O, imports, driver, clock or retained state. The named exports
and `structuralView(input)` take plain JSON and return plain JSON without mutating inputs. The golden vectors in
`tests/vectors/structural-view.vectors.json` are the contract for another implementation. The runtime caller collects through the vendored aria engine in isolated worlds. Visibility, pointer reception, masking and frame discovery are producer/caller responsibilities.

## Shapes

```js
Node = { role, name?, key?, states?: string[], url?, value?, box?: {x,y,width,height}, children?: Node[] }
Frame = { prefix: '' | 'f1' | 'f2' /* ... */, name: string | null, tree: Node }
Table = { keys: { [encodedIdentity]: refString }, next: positiveSafeInteger }
Options = { interactive: true, query: null, limit: 100, offset: 0, text: false, maxChars: 6000 }
input = { frames: Frame[], table?: Table, options?: Partial<Options> }
output = { lines: string[], refs: Ref[], count, truncated?: true, of?: number, offset,
           frames: {prefix, name}[], table: Table }
Ref = { ref, role, name, states: string[], href?, value?, frame? }
```

Roles are lowercase ASCII tokens (`[a-z][a-z0-9-]*`); names, keys, URLs, values and states are strings. Keys are
nonempty opaque producer identities. Missing names mean `''`. `text` nodes carry their text in `name`; the module's
synthetic `fragment` carries zero or more roots and has no line. Boxes are finite numbers with nonnegative width and
height; they are copied through tree operations but not rendered or used to infer visibility. Unrecognized properties
are ignored. Empty child lists are omitted except on a synthetic fragment. The intermediate assigned Node additionally
has `ref`. Caller-supplied intermediate refs are replaced by `assign`; only the table confers a public ref.

Frame order and tree preorder are output order; prefixes must be unique. `frames` metadata includes even empty frames.
The top frame has no `frame` property in its Ref; child frames have their prefix. Frame names are metadata, not extra
lines. Disabled nodes with keys remain addressable. A role alone does not prove interactivity.

Defaults apply to absent options, not null. `query` may be null or a string. Limit is a positive safe integer clamped
to 400; offset and maxChars are nonnegative safe integers. There is no implicit maxChars upper bound. `count` counts
returned **lines**, including structural lines, not just controls. `of` is the filtered, rendered line total before
pagination. The table defaults to `{keys:{}, next:1}`.

### Table identity encoding

The brief's string-valued key-to-ref table cannot detect a role/name change if its property name is only the producer
key. This implementation keeps the requested `{keys, next}` shape and **encodes the required identity in the property
name**: `JSON.stringify([framePrefix, producerKey, exactRole, exactNameOrEmptyString])`. Values are full ref strings,
for example `{"[\"f1\",\"e7\",\"button\",\"Save\"]":"f1e3"}` with `next:4`.
This is the explicit caller-facing table convention, not hidden metadata or module state. The caller must round-trip
the returned table verbatim; a bare `{producerKey:ref}` table is refused as `bad_table`.

`next` is one global counter across frames, starting at 1; it is the next unused number, not the last allocated one.
All stored numbers must be distinct and below next. Each frame/producer identity has at most one entry. Role/name
comparison is exact before display cleaning or query normalization; changed states, values, URLs or geometry do not
change the ref. When a role/name changes, the previous entry for that frame/key is replaced, and next is allocated.
Changing a name back later still allocates a new ref. Unobserved identities remain in the table for later snapshots;
no session reset or eviction is inferred. The caller must reset the table when its producer identity lifetime ends.

## Operations

All are named exports. For the existing pure-module vector convention, `structuralView({op, ...})` dispatches these
same operations. With **no op**, it composes the view. An unknown op is `{error:'unknown_op'}`.

| Export | Input | Output |
|---|---|---|
| `prune` | `{tree}` | `{tree}` |
| `filter` | `{tree, options?}` | `{tree}` |
| `assign` | `{frames, table?}` | `{frames, table}` with refs on keyed Nodes |
| `render` | `{frames}` | `{lines, refs}` |
| `cap` | `{lines, refs, options?}` | `{lines, refs, count, truncated?, of?, offset}` |
| `fromAriaTreeJson` | `(jsonArray, {prefix:''}?)` | a Node (synthetic fragment) |
| `structuralView` | `{frames, table?, options?}` | the complete output above |

Adapter dispatch uses `{op:'fromAriaTreeJson', json, options?:{prefix}}`. Malformed trees/frames/cap inputs return
`bad_input`; options return `bad_options`; tables return `bad_table`; malformed adapter inputs return `bad_aria_json`.
Standalone render refuses duplicate public refs or refs from another frame; cap requires complete Ref records with
string-array states, matching frame prefixes and distinct refs.
Duplicate producer keys within one frame return `duplicate_key`; exhausting safe integer allocation returns
`ref_exhausted`. Errors have the form `{error:code}`, without partial results or input mutation. Inputs are acyclic
plain JSON; no cyclic-object or unbounded recursion guarantee is made.

### prune

1. Recursively splice out unnamed `generic`, `none`, `presentation` and synthetic `fragment` wrappers. Keep any
   wrapper with a key/ref, state, URL or value; it may represent a pointer-receiving node or meaningful information.
2. Collapse unnamed `group` nodes with zero or one child under the same conditions. Never collapse a named group,
   heading, landmark, row, list or other semantic node merely because it has one child.
3. Merge adjacent plain `text` siblings after splicing, inserting one space and collapsing whitespace. Keyed/stateful
   text is not merged. Preserve order. Return the sole remaining root, or a synthetic fragment for zero/multiple roots.
4. Noise (17 Oct 2026, from the DevTools-MCP survey): a plain `text` node whose cleaned, whitespace-collapsed name is
   empty is dropped (a no-break space, a formatting mark); a node whose only child is a plain `text` node with the
   same cleaned, whitespace-collapsed name as the node's own nonempty name loses that child (a link whose text is its
   name). Case is not folded; a second child of any kind, a keyed/stateful text, or a differing name keeps the child.

### filter

Default eligibility is a key, `heading`, or a landmark: `banner`, `complementary`, `contentinfo`, `form`, `main`,
`navigation`, `region`, `search`. `interactive:false` makes every node eligible. `text:true` adds `text`, `paragraph`,
`blockquote`, `caption`, `code`, `definition`, `term`, `note` blocks. Ancestors of surviving nodes are retained then
compressed by prune, so rows/lists can supply structure without themselves being eligible.

Query matching uses NFKC, locale-independent Unicode case folding, NFKC again, then collapsed/trimmed whitespace.
Folding expands sharp S, unifies sigma forms and preserves dotless i; Cherokee folds to uppercase. The implementation
uses per-code-point upper/lower mappings with these exceptions (no locale-specific casing). Query words are ANDed as
substrings of the node's role, name and direct plain text children combined. Words may occur in any order. URL, value,
states and frame names are not searched. An empty/whitespace query is no restriction. A matched ancestor does not
automatically include nonmatching descendants; matching descendants retain their ancestor chain. Text is searched
before clipping, including direct producer text attached to a control.

For unkeyed text blocks, a block with only plain text children becomes one block with their text joined to its name;
then the cleaned display name is clipped to 120 Unicode scalar values, without an ellipsis. This applies also under
interactive:false. Keyed control names are never clipped. Mixed blocks keep their non-text structure. Query/display
normalization never changes an identity's role/name in the assigned table.

### assign and composition

Assign walks each frame in input order and each tree in preorder. A known encoded identity keeps its ref; otherwise
it receives `prefix + 'e' + next` and increments next. Keys from different frames cannot collide. Duplicate keys in
one frame are refused even if their names agree.

Composition is **prune → assign → filter → render → cap**. Allocation precedes query and paging, so options cannot
renumber a snapshot's controls. Consequently the table can contain refs that are not present in the returned lines.
`refs` only describes displayed controls; the table preserves the producer mapping. State is supplied and returned
on every call; the module neither acts nor resolves a target against a live page.

### render

One preorder line per surviving node, except synthetic fragments. A line is indentation, optional ref plus space,
role, optional quoted nonempty name, bracketed states, optional ` → URL`, optional ` = "value"`. A plain `text`
node with a nonempty cleaned name and no ref, state, URL or value renders its quoted name alone, without the `text`
role label (17 Oct 2026): the quotes say it is text. A text node with a ref, a state, a URL, a value or an empty
cleaned name keeps the label. Names and values use
JSON string escaping. C0/C1 controls, Unicode format controls and U+2028/U+2029 are removed from display names, states,
URLs and values, so they cannot inject new lines. Other characters and whitespace stay as supplied. Masks such as
`Bearer [masked]` are passed through unchanged; this module performs no secret detection or masking.

States retain input order with duplicates/empty strings removed after cleaning. A heading's positive `level=N` becomes
`hN` and is omitted from that line's brackets (retained in Ref.states). Indent increases under `list`, `listitem`,
`row`, `rowgroup`, `table`, `grid`, `tree`, `treeitem`, and is capped at two levels (four spaces). Other ancestors add
no indentation. In composed scans with `interactive:false` and `text:true`, table subtrees retain
uncapped indentation so nested-table row ownership remains structural. Standalone render and other scans
keep the compact cap. An unnamed keyed generic node retains up to 120 characters of each inline text run; its line appends ` : "text"` and does not render those runs twice. Its Ref.name remains empty: inline text is not an accessible name. This keeps virtualized rows readable. A nameless button renders `e1 button`, with `name:''` in refs. Ref records use the original role and
cleaned name/states; `url` becomes `href`. Boxes are not part of the public lines/refs.

### cap

Slice lines by offset and clamped limit, then take the longest contiguous prefix that fits maxChars. Count Unicode
scalar values, including one newline between retained lines; never emit a partial line or skip an oversized line to
show a later one. A too-small ceiling can return zero lines. Refs are restricted to ref tokens at the start of retained
lines (after indentation). If any original line is omitted, including earlier offset lines, return `truncated:true`
and `of:total`. Otherwise omit both. Offset is echoed, including when beyond the end. A caller can continue at
`offset + count`; when count is zero at a nonempty page it must increase maxChars to make progress.

## Vendored aria JSON adapter (source inspected at 0fc094726)

Exact type: `src/vendor/playwright-aria/upstream/isomorphic/ariaSnapshot.ts:58-79`:

```ts
type AriaNodeJSON = {
  role: AriaRole | 'iframe' | 'text'; name?: string;
  checked?: true | 'mixed'; disabled?: true; expanded?: true; active?: true;
  invalid?: true | 'grammar' | 'spelling'; level?: number;
  pressed?: true | 'mixed'; selected?: true; ariaHidden?: true;
  ref?: string; cursor?: 'pointer'; box?: {x:number,y:number,width:number,height:number};
  url?: string; placeholder?: string; text?: string; children?: (AriaNodeJSON | string)[];
};
type AriaSnapshotJSON = AriaNodeJSON[];
```

`upstream/injected/ariaSnapshot.ts:464-534` returns **`{json: AriaSnapshotJSON, iframeDepths}`**. Pass its `.json` to
this adapter, not the return envelope, a JSON string, the internal AriaSnapshot, or the YAML renderer output.
Lines 510-531 encode a single string child as `text`, mixed children as strings/objects, and top-level strings as
`{role:'text', text}`; the internal fragment root is omitted. False states are omitted. Lines 472-508 emit names,
states, refs, optional boxes, URL, placeholder and ariaHidden. The YAML annotation order is in
`upstream/isomorphic/ariaSnapshotRenderer.ts:38-79`.

The adapter always returns a synthetic fragment. It copies role/name/URL/box; converts `ref` to `key`; prefixes a bare
`eN` with the requested frame prefix (already-prefixed refs remain verbatim); converts states in renderer order to
strings, then appends `aria-hidden` and `cursor=pointer`. This prefix namespaces producer identities; assign separately
namespaces public refs with Frame.prefix. Use the same prefix for both. It converts a text node to `{role:'text',name}`,
other `text` properties to text children, and mixed string children to text Nodes. Empty text/URL are preserved.
`placeholder` is deliberately omitted: it is neither the accessible name nor a value in the module's Node contract.

There is **no `value` field** in the producer JSON. Inputs/textareas put their value into a string child except for
checkbox/radio/file (`upstream/injected/ariaSnapshot.ts:300-302`); the JSON does not distinguish this from other text.
The adapter therefore preserves it as text and does not guess a value or promote it to an accessible name. Native
Node inputs can explicitly supply value. No states, missing false values, geometry or accessibility text are inferred.

AI mode uses interactable refs (`upstream/injected/ariaSnapshot.ts:58-70`); visible pointer-receiving nodes get a ref,
reused only while role/name agree (`:220-232`). Iframe nodes do not include child-frame content; `iframeDepths` is
separate metadata (`:469-470`). Callers must supply the independently collected frame trees and names. A depth-limited
producer output has no completeness flag; this module cannot report omitted producer nodes in `of`.

### Integration

`browser-kernel-structural-view.mjs` calls the engine export’s AI tree and JSON renderer. The runtime collects each document through `#frameReader`, stores refs by frame and loader, and resolves them in the same isolated world. The existing secret-display contract masks producer JSON before it reaches the pure module. Recomputing the engine tree for a retained element validates its current role/name against the scanned identity.

### Miss hints

`scanMissHint({reply,words?,find?})` returns the original reply unchanged (SCANHINT-OFF, 17 Oct 2026): a missed word lookup carries no `{op:"scan"}` offer. Measured on GLM-flash, the offer was taken once in fourteen misses and cost up to thirteen repeated looks; scan stays reachable through help, and a stale scanned ref still answers `next:{op:"scan"}` from the act's own refusal.

### Frame planning

`scanFramePlan({frames:[{url,detached}]})` returns indices: attached HTTP(S) and about:srcdoc documents first, then attached unaddressed documents, preserving order within each group; at most 16. The rest count in framesUnread. The caller inspects holder visibility and removes hidden frames before assigning f1, f2, and so on. `scanFrameSelection({frames:[{prefix,name,frameName,url}],frame?})` selects a zero-based index or an exact unique prefix/name/URL. Invalid selectors yield bad_frame; absent or ambiguous matches yield frame_unavailable.
