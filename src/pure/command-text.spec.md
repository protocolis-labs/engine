# command-text — FC-0092

`parseCommandText(text)` accepts a string. Trim it, try one whole JSON value;
expand a whole array once. If whole JSON fails, parse each nonempty trimmed
line independently (do not flatten arrays in the line fallback). Empty input,
empty arrays and non-object rows return `{refused:"not_object"}`; malformed
JSON returns `{refused:"not_json"}`. Otherwise return `{commands:[...]}`.
No refusal includes caller text. The front door separately requires a string
`op`, retaining its prior check. `then` expansion remains the client's work.

Vectors compare the unchanged client.mjs parser before `expandThen` with this
pure parser, including whitespace, scalar, null, array and JSON-lines cases.
As with client.mjs, F-1 read clamp provenance is not applied to stdin commands:
its `whole` provenance belongs only to a single positional whole-JSON source.

The public wrapper asynchronously reads stdin once, capped at 1 MiB of bytes,
refuses a TTY and mixed sources, and forwards the identical text through a pipe.
Only `-`, never that text, enters the child's argv. Passive help, settings and
session behavior still precedes owner startup.
