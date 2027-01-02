# Mapped sites: run a pre-mapped site without a browser

A mapped site is a reviewed description of a website's sign-in and of the operations an application needs from it.
A person installs it once. After that APC signs in with the vault's values by itself, without a browser
and without a window. Only a map that names `signIn.browser` itself uses a browser session for it (see "A sign-in that
needs a browser").
It keeps the session (cookies and captured tokens) in its own encrypted store and runs the operations by name, with
requests of its own over the same HTTPS addresses the site uses. The caller never sees a password,
cookie or token, and APC never contacts an origin the map does not name.

```
apc site add example.yaml --login keevault://REF     # install (a person reviews the map first)
apc site run example list --input '{"from":"2026-12-01","through":"2026-12-07"}'
apc site run example document --input '{"id":"123456789"}' --out document.pdf
apc site status example
```

From Node: `import { openSiteRuntime } from '<engine>/src/apc-mapped-site-cli.mjs'`, then
`(await openSiteRuntime()).run(site, operation, input, { login })`, or `siteClient(socketPath).run(...)` from
`src/apc-mapped-site-server.mjs` against `apc site serve`.

## Outcomes

Every reply has `ok` and a typed `outcome`:

| Outcome | Meaning | Latched until a person clears it (`apc site clear`) |
|---|---|---|
| `ok`, `signed_in` | done | |
| `challenge` | a CAPTCHA or bot wall (HTML markers, `cf-mitigated`, or the map's rule). It ends that one request; the next one asks again within the map's ceilings | no (only where a map's rule says `latch: true`) |
| `mfa` | the site asked for a code after the password. The reply carries `challenge` (the ask's reference) and, where the page says so, `needsCode.sentTo`. The person continues with `apc site signin SITE --login REF --otp-stdin --challenge REF`; an agent hands the code in with `op: site` (`code`, `challenge`). See [A sign-in with a code step](#a-sign-in-with-a-code-step) | yes (an ask is held for a read; a refused code keeps the ask for one more try, unlatched) |
| `locked`, `reset`, `terms` | from the map's rules | yes |
| `credential_refused` | the sign-in was rejected; also lifts when the vault entry is changed | yes |
| `rate_limited` | HTTP 429 | |
| `unavailable` | network, DNS, TLS, timeout or 5xx. **Never** `challenge` | |
| `unexpected_page` | a response did not match the map | |
| `budget` | a ceiling: sign-ins per hour or per day, an operation's interval, window or count, or the login is busy | |
| `login_required` | the session ended and no automatic sign-in was allowed (writes, `--no-signin`) | |
| `refused` | APC refused: the vault's release gates, an origin outside the map, an unsafe environment | |
| `unknown` | a write that may have reached the site but whose result is not known. Never replayed | |

## Behaviour

- **Custody.** The vault's values are released for one request URL at a time, only to `credential.origins`, through the
  broker's own gates (release mode, a site lock, Site binding), and each release is written to the credential audit. A
  map cannot put a vault value in a URL. Results are masked for the vault's values, captured secrets and HttpOnly
  cookie values. Documents (`result.as: bytes`) are returned unchanged with their sha256.
- **Sessions** are kept per site and login and reused across runs. An ended session (`session.loginRequired`, or an
  expired captured JWT) is signed in again once, automatically, and a read is retried once. A write is never resent.
- **Ceilings** hold whoever calls: `limits.signInsPerHour` per login, `limits.minRequestIntervalMs` between requests,
  one operation at a time per login, and per-operation `limits` (`minIntervalSeconds`, `perHour`, `perDay`, a daily
  `window` in a time zone).
- **Redirects** are followed only when a step or operation says `follow`, and only inside the map's origins; a redirect
  anywhere else is returned, never followed.
- **Audit:** `<broker state>/mapped-sites/audit.jsonl` records site, a login key (not the username), operation, outcome,
  request count, bytes and status class. Never a value, cookie, token or body.
- `APC_MAPPED_SITES_PROXY=http://host:port` sends every request through an HTTP CONNECT egress proxy.
- **A plain client:** requests carry exactly the map's headers (plus `accept-encoding` when the map sets none, and the
  cookie jar's `cookie`), never what a browser fetch adds (`sec-fetch-*`, `accept-language: *`); gzip, deflate and br
  answers are decoded. A web firewall can tell the two apart.
- **Who decided:** every stop carries `decidedBy`: `site`, `apc` or `network`. An engine robot-wall rule names the
  marker that matched (`engine_rule:<marker>`).

## The map (`schema: apc-mapped-site.v1`)

```yaml
schema: apc-mapped-site.v1
site: example                 # lower-case name
origins: [https://www.example.com, https://login.example.com]   # nothing else is ever contacted
credential:
  origins: [https://login.example.com]                          # the only origins that may receive vault values
  fields: { username: UserName, password: Password }            # placeholder name -> vault field label (default)
userAgent: "Mozilla/5.0 ..."
limits: { signInsPerHour: 4, minRequestIntervalMs: 3000, timeoutMs: 30000, maxBytes: 2000000 }
signIn:
  steps:
    - name: page
      request: { method: GET, url: "https://www.example.com/login" }
      follow: true
      expect: { status: 200, contentType: html, url: { host: login.example.com } }
      extract:
        csrf: { from: html, input: __RequestVerificationToken }
    - name: password
      request:
        method: POST
        url: "https://login.example.com/Account/Login"
        form: { Username: "{{login.username}}", Password: "{{login.password}}", __RequestVerificationToken: "{{vars.csrf}}" }
      follow: 3
      fail: [{ when: { body: "invalid (user name|password)" }, outcome: credential_refused }]
      # where the password lands: the code page, or already signed in (a device the site remembers)
      expect: { status: 200, anyOf: [{ url: { host: login.example.com } }, { url: { host: www.example.com }, cookie: session }] }
      extract: { csrf: { from: html, input: __RequestVerificationToken, optional: true } }
    - name: codeForm                        # run only as a retry (below), never on the way down: the form again, a fresh token
      request: { method: GET, url: "https://login.example.com/Account/Code" }
      extract: { csrf: { from: html, input: __RequestVerificationToken } }
    - name: code
      needs: otp                            # the person supplies it; {otp: vault} is the vault's own one-time-code entry
      when: { url: { path: /Account/Code } }   # only where the password landed on the code page
      sentTo: "sent to {{vars.masked}}"     # what the page says, masked as the site shows it (never a whole number)
      retry: { code_refused: [codeForm] }   # what a person would redo before a second try
      request: { method: POST, url: "https://login.example.com/Account/Code", form: { Code: "{{otp.code}}", __RequestVerificationToken: "{{secret.csrf}}" } }
      fail: [{ when: { body: "did not match" }, outcome: code_refused }]
      expect: { status: 200, url: { host: www.example.com }, cookie: session }
session:
  loginRequired: [{ status: 401 }, { status: 302, location: { host: login.example.com } }]
  # keepCookies: [device]                  # cookies kept across sessions (a remembered device); deleted by apc site remove
operations:
  orders.list:
    description: Orders in a date window
    input: { from: { type: string, pattern: "^\\d{4}-\\d{2}-\\d{2}$" } }
    request: { method: GET, url: "https://www.example.com/api/orders", query: { from: "{{input.from}}" } }
    expect: { status: 200, contentType: json }
    result: { as: json, select: items }
    limits: { minIntervalSeconds: 300 }
```

### From an empty machine to a usable map

A person creates or links the vault login first, then installs the map for that exact login:

```sh
apc credentials create --type login --origin https://portal.example
apc site add portal.yaml --login keevault://REF
apc site allow portal --login keevault://REF
```

`credential.fields` maps placeholder names to vault field labels. For example,
`fields: {username: UserName, password: Password}` means `{{login.username}}` releases the vault's `UserName`
field and `{{login.password}}` releases `Password`; the labels are not necessarily the placeholder names. A capture
with `secret: true` is referenced as `{{secret.NAME}}`, while an ordinary capture is `{{vars.NAME}}`.

The broker signs in by itself, without a window and without asking, on the saved login's own site: the same registered
domain over https, or the exact saved address. A map that would send the password anywhere else is refused with
`destination_not_saved_site`. (With the transfer gate turned off, the map's own `credential.origins` decide instead.) `broker_relay_required` means that a person has set the transfer gate to approval, PIN or a
reviewer (**Settings → Secret transfers → Transfer gate**); a run without a browser cannot ask, so nothing is sent. Do not
work around this setting by putting a password in an operation input.

**Placeholders:** `{{login.NAME}}` (vault values; credential origins only, never in a URL), `{{otp.code}}` (a step with
`needs: otp` or `needs: {otp: vault}`), `{{input.NAME}}` (operation inputs, URL-encoded in a URL by default), `{{vars.NAME.path}}` (captured
values), `{{secret.NAME}}` (captured secrets, masked everywhere), `{{pkce.verifier}}`, `{{pkce.challenge}}`,
`{{random.uuid|hex|state|nonce}}`, `{{now.ms|s|iso}}`. Filters: `| url`, `| form`, `| base64`, `| base64url`, `| json`,
`| lower`, `| upper`, `| trim`, `| raw`.

**Request bodies:** `form` (URL-encoded), `json` (a placeholder that is a whole string keeps its type), `jsonFrom` +
`jsonSet` (send a captured JSON document back with fields set, for callback-style sign-ins), or `body` + `contentType`.

**Captures** (`extract`): `from: body` + `regex` (+ `group`, `parse: json|jwt`), `json` + `path`, `html` + `input`,
`header` + `name`, `cookie` + `name` (secret by default), `url` / `location` (+ `query`), `var` + `path`. Add
`secret: true` to keep a value only in custody, `pattern` to validate it and `optional: true` to allow it to be absent.

**Step names:** every step `name` is 1–64 letters, digits, `_`, `-`, or `.`, beginning with a letter; names are unique.
Stops report it as `step`, and `set`/`extract` values are available only by their declared names. A step uses one `request` or one `set`, then optional `follow`,
`fail`, `expect`, `extract`, and `when` (the same tests as `fail`; unmet by the page the step before landed on, the step is passed over). A mutating non-commit request says `prepares: true`; the one final request says
`commit: true` and uses `readBack` or `confirm`.

**Read-back shape:** always use the same object shape in maps and examples:
`readBack: {operation: booking.status, expect: {reference: "{{input.reference}}", status: done}}`.
`expect` is a JSON path-to-value map, not a whole matcher object. `count: {where: {field: value}, is: 1}` counts array
members; top-level `extract.from: json` can use `where: {field: value}` to select exactly one member. HTML tables use
the same `where` idea beside `table`; zero or multiple rows refuse rather than choosing the first.

**Tests** (`expect`, `fail[].when`, `session.loginRequired`): `status` (numbers or `"4xx"`), `contentType` (`json`,
`html`, `text` or a prefix), `header`, `location` / `url` (`origin`, `host`, `path`, `pathPattern`), `cookie`, `noCookie`,
`json` (path to a value, or `{exists, not, in, pattern, type}`), `body` / `noBody` (patterns). `fail` rules come first
and name an outcome; then the engine's own rules (429, 5xx, bot walls); then `expect`.

**Files and runtime environment:** `result: {as: bytes}` returns a document; the CLI writes it with `--out FILE` and
returns its size and sha256. An agent uses the same operation through `downloadPath: "/absolute/output"`; APC writes
atomically, mode 0600, and never overwrites an existing path. Upload inputs are local absolute paths of `type: file`.
`NODE_OPTIONS` must not enable an unreviewed loader or preload when running mapped-site commands; an unsafe environment
is refused before a request. Use the project's normal Node invocation, for example `NODE_OPTIONS= node ...`, when a
clean mapped-site process is needed.

A map may allow direct requests on the signed-in session with `send: { methods: [GET] }` (`apc site send`): map origins
only, and a header may name a captured secret.

## More map features

- **`binding`** (top level, same form as an operation's `input`): facts a person enrols with each login, such as an
  account number and name. `apc site add FILE --login REF --bind account=1234567 --bind 'accountName=…'` or
  `apc site bind SITE --login REF --bind …`. Used as `{{binding.NAME}}`; changing a binding ends that login's session.
- **Expectations that compare** with `{{input.…}}`, `{{binding.…}}` or `{{vars.…}}` (never a vault value or secret);
  `json` tests also take `min`, `max`, `normalized` (whitespace-collapsed, case-insensitive equality) and
  `count: {where: {field: value}, is | min | max}` over an array, e.g. exactly one account row with the enrolled number
  and name. `body` and `noBody` may be lists of patterns.
- **`digits`** in a `json` test: the same number in digits, leading zeros ignored, as a JSON string or number (an
  account a site writes 712345 and a person enrols 0712345). **`contains`** in a `json` test: a text holds this value as
  a word of its own (see [A PDF as proof](#a-pdf-as-proof)). **`anyOf: [test, test]`** (2 to 4): the answer meets one of
  them, for an envelope not yet seen (`{rows: [...]}` or a bare list). In a `json` test, **`$`** is the whole answer.
- **`{{x | slice:START:END}}`** cuts a value (a PRO split 3 + 7).
- **`ignoreCase: true`** on `location` / `url` tests and beside a capture's `pattern`.
- **Fail rules** may `latch: true` any outcome (a page that could be several things is `unexpected_page`, latched).
  Once a vault value has gone out, every sign-in stop latches except `unavailable`, `rate_limited`, `budget` and
  `challenge`.
- **`limits.signInsPerDay`** (optional, 1 to 1000): a cap on sign-in tries in any 24 hours, beside
  `signInsPerHour`. Every try counts, whatever became of it. One over the cap answers `budget`, reason
  `sign_ins_per_day`, with `retryAfterSeconds` and nothing sent; a read that would need a sign-in is held the same
  way. `status` shows `signInsLastDay` and `signInsPerDay` for a map that has the cap. A map without it is unchanged
  (its digest too). With a challenge no longer latching, the two sign-in ceilings are what bounds how often a
  password can go out again.
- **A challenge does not latch.** The request that met it ends with `outcome: "challenge"`, `latched: false`;
  the sign-in ceiling and each operation's own ceilings are what hold the next try back. A write that meets a
  challenge after its request left answers `unknown` (reason `challenge`) and is never sent again. A rule may still
  latch a challenge it names. A challenge latch a session record carries from before this rule is lifted at its next
  use (audit `latch_dropped`). The audit line of every stop says whether it latched (`latched`). What only a person
  settles still latches, and a map cannot switch that off: `mfa`, `locked`, `reset`, `terms`, `credential_refused`.
- **Operation options:** `once: true` (never resent, even after a re-sign-in), `requires: {operation, key, json}` (only
  after another operation of this session answered as stated for the same key; used once), and `limits.key` (keep
  `minIntervalSeconds`, `perHour`, `perDay`, `perSession` per input values), `limits.minGapSeconds` (between any two runs
  of the operation on the login), `limits.perSession`.
- **A sign-in that needs a browser:** `signIn.browser.start` (with or without HTTP `steps`) and `session.check` (a read
  that needs no input). A browser signs in; its context's cookies are adopted (`adopt()`), only those of the map's
  hosts, proved with `session.check`, then everything runs without a browser. When that session ends the answer is
  `login_required` / `browser_sign_in`. From a live APC browser session that has signed in (a person, or the engine past
  a robot check): `apc --session LABEL '{"op":"siteAdopt","site":"SITE"}'` (optionally `"login"`). The session's cookies
  for the map's own addresses and the browser's user agent go in-process to the mapped site, which proves them with
  `session.check` and keeps them encrypted; later requests carry that browser's user agent. The reply is the outcome and
  a count, never a cookie. Ordinary sessions only: refused with `identityId` and in hosted mode. Only maps that declare
  `signIn.browser`, and their `session.check` must assert the account (an expectation on `{{binding.…}}`), so a browser
  signed into some other account is never adopted under the installed login. The user agent is read in an isolated
  world, so page script cannot choose it.
- **Paged reads:** `pages: {count: {request, path, expect?}, size, rows, maxRows?}` on a read whose `request` sends
  `{{page.number}}` (and may send `{{page.size}}`). APC sends the count request, then pages 1 to ceil(count / size), and
  answers `{recordCount, rows}` only when every page but the last is full and the rows add up to the count; otherwise
  `unexpected_page` / `incomplete_pages` with no rows. A zero count sends no page request. `rows` is the path of the
  row list in a page (`$` for a page that is itself the list), or up to three such paths, the first list found wins.
  More than `maxRows` (default 5000) is `budget` / `too_many_rows` before any page is fetched.
  A paged read names `key` (a row field every row has and no two share; else `duplicate_rows` / `row_key_missing`),
  `recount: true` (the count is read again after the last page; a change is `count_moved`), or both: a set that moves
  between pages can repeat one row and drop another while still adding up to the count.
  `limits.maxRequests` / `limits.deadlineSeconds` (paged and combined reads) bound one run: pages that would pass the
  request bound are refused after the count (`budget` / `max_requests`), and a request that could not finish by the
  deadline is not sent (`budget` / `deadline`); one deadline signal covers every hop of a request, an automatic
  sign-in inside the read counts against the same bounds, and pages whose pacing alone would pass the deadline are
  refused after the count.
  A row that leaves above a page boundary while another arrives below it, between two page reads, keeps the keys
  unique and the count unchanged; `verify: true` (with a `key`) reads pages 1..last-1 again after the last page and
  requires the same keys in the same places (`moved_set`). **Limit:** a change undone between the two reads of a page
  is not seen; only a site snapshot or cursor could.
- **Combined reads:** `combine: {name: operation, …}` runs the named reads one after another on one session and answers
  `{name: result, …}`. The first part that is not `ok` is the answer, with `part` naming it; there is never a partial
  result. Each part's inputs must be declared alike on the combined read; each part keeps its own `limits`, and the
  combined read may have its own. A combined read that sends nothing (no session, a part's ceiling) does not use up
  its own interval.

## Whole-task operations with steps

An operation may have one `request` (the form used by the examples above) or an ordered `steps` list, never both.
Steps are still part of `operations`: they use the same site, login, input validation, session, limits, audit, and
`op: site` front door. A step has these keys:

| Key | Meaning |
|---|---|
| `name` | Required short unique name. It appears in a stop's `step`. |
| `request` | One checked request. Its URL must be on `origins`; it may use `input`, `binding`, `vars`, `secret`, `random`, and `now`. |
| `set` | Instead of `request`, set captured `vars` from safe templates. A step has either `set` or `request`. |
| `follow` | `false`, `true`, or a redirect hop count. Redirects remain inside `origins`. |
| `fail` | Ordered response rules. A matching rule stops with its named outcome. |
| `when` | The step runs only where the previous step landed (the same tests as `fail`, on that page); otherwise it is passed over. |
| `expect` | The response must match these tests or the step stops `unexpected_page`. `anyOf` accepts any one of several shapes. |
| `document` | The answer of this GET is a PDF; `expect` and `extract` see its text. Before the commit only. See [A PDF as proof](#a-pdf-as-proof). |
| `extract` | Named values to keep in encrypted session custody. See below. |
| `prepares` | Required `true` on a mutating non-commit request. It may create a draft or hold, so a stop says it is not done. |
| `commit` | Marks the one final mutating step. At most one step may have it. It must name `readBack`. |
| `review` | `{fields: [names]}` pauses before the next step and returns only those named fields as information for the agent. |
| `readBack` | `{operation: READ, expect: JSON_TESTS}`. The named operation must be a single-request read, and `expect` must compare at least one task input such as `{{input.reference}}` or `{{input.amount}}`. A bare status is not proof of this task and is rejected. |
| `confirm` | `{answer: {json: JSON_TESTS}}` or `{answer: {text: "..."}}` proves the commit from its own JSON/redirected HTML answer when no read-back exists. Text may name a labelled value or table-row text. The answer must match and carry something of this task, such as `{{input.reference}}`, `{{input.amount}}`, or a date input. |

A commit names `readBack` or `confirm` (or both). Proof order is read-back first when present; otherwise the commit answer
must match `confirm.answer`. Set `follow: true` on a form POST when its confirmation is the page reached by a same-map
redirect. A successful HTTP status alone never proves the task. The `readBack` object is always
`{operation: NAME, expect: {path: value}}`; `confirm` is always `{answer: {json: {path: value}}}` or
`{answer: {text: "..."}}`.

Once the commit has left, the steps are not begun again, whatever a later page asks for, and every end but a proven one is
`unknown` with its own `reason`: a landing that cannot be reached, a sign-in page, a rule or an `expect` of a later step.
(A commit the site itself answers with 401 was not taken: `login_required`.) A `review` stands before the commit. When the
commit was proven and only a later step failed, the `unknown` carries `commit: "proven"` and `confirmedBy`: it is done, do
not send it again.

The same holds for a write of one request. Its own answer may say that it was not taken: a 401, the sign-in page itself, a
429, or a redirect straight to the sign-in page (an address a `loginRequired` test names with `url`, or a page of
`signIn.steps`). Where the answer led on to another page first, what that page says is about that page: a sign-in
(`session_ended_after_write`), a 404 or a 429 there is `unknown`. A stop before anything left (a value missing, a bound used
up, no connection) is never `unknown`.

A task has at most 16 steps and at most one commit. A write operation with steps is declared with `kind: write`; a
read-only stepped operation may omit `kind`. Set `money: true` on a money operation. The existing
`broker.paymentMode` setting decides its route: `off` (the default) runs it browserlessly; `ask`, `pin`, or `remember`
returns `needs_browser` before any request and names the ordinary browser-session route, where the existing Relay gate
works. There is no mapped-site approval field or new approval store. The operation's `input` is shared by every step. A commit is never called done merely because its HTTP response was 2xx: APC runs `readBack` and compares the returned JSON,
or checks the commit answer against `confirm.answer` when the site has no later read. A missing, changed, or mismatching
proof returns `unknown` and includes no claim of success.

### Extraction from JSON, forms, selects, and tables

`extract` is a map of safe variable names. A missing non-optional capture stops the task; `optional: true` permits
absence only. `secret: true` keeps the value in custody and makes it available only as `{{secret.NAME}}`; ordinary
captures are `{{vars.NAME}}`. `pattern` validates a captured scalar.

```yaml
extract:
  csrf: {from: html, input: __RequestVerificationToken, secret: true}
  bookingId: {from: json, path: confirmationId, secret: true}
  invoiceId: {from: json, where: {number: "{{input.reference}}"}, path: id}
  selectedStatus: {from: html, select: status}
  invoiceRow: {from: html, table: invoices, cell: "B-1007"}
```

- `from: json` with `path` reads a JSON path. Adding `where: {field: value}` requires the answer to be a list and
  requires exactly one matching member; zero or two matches is `refused`, never the first row.
- `from: html` with `input` reads a named form input, including hidden fields. `form` optionally limits it to a named
  form. No page JavaScript is run.
- `from: html` with `select` returns the option values and visible labels of a named `<select>`.
- `from: html` with `table` returns table rows as text; `cell` selects the unique row containing the named cell text.
  HTML that has no usable server-built form/table data can only be reported as `needs_browser`; APC does not guess by
  executing scripts.
- `from: html` compares names, values, addresses and words as a browser reads them: a page may write `_` as `&#x5F;`. Write the
  plain name in the map; the name as the page's source has it is understood too. `from: body` with `regex` looks at the text as it was sent and decodes nothing.

### Review and continue protocol

The first command is an ordinary site operation request. A review is a hard pause, stored encrypted in the session
record for that login for ten minutes and consumed once. The caller and reply are value-safe outside the explicitly
named review fields:

```json
{"op":"site","site":"example-booking","operation":"book","input":{"reference":"B-1007"}}
```

```json
{"ok":true,"site":"example-booking","operation":"book","outcome":"review","decidedBy":"apc","review":{"fields":[{"name":"reference","value":"B-1007"}]},"requests":1}
```

After the agent receives the review, it sends the exact same input with the one-time continuation and approval:

```json
{"op":"site","site":"example-booking","operation":"book","input":{"reference":"B-1007"},"continueRun":true}
```

The reply is `outcome: "ok"` only after the commit and matching read-back. A different input, a second continuation,
or an expired review is `refused`; no commit is sent. A review is information, not an approval gate. `again` remains the existing
explicit uncertain-write path and never silently retries.

### Uploads and downloads

A file input is declared as `type: file`, with optional `maxBytes` and `contentTypes`. A request may contain one
bounded `multipart.file` part and ordinary `multipart.fields`:

```yaml
input:
  proofFile: {type: file, maxBytes: 8388608, contentTypes: [application/pdf]}
request:
  method: POST
  url: https://carrier.example/attachments
  multipart:
    file: {input: proofFile, field: document, maxBytes: 8388608}
    fields: {reference: "{{input.reference}}"}
```

The agent supplies a local absolute path as `proofFile`. APC reads it once, bounds it before sending, uses the file's
basename unless `multipart.file.filename` says otherwise, and never puts bytes, the path, or the filename in a map
result or audit. A failed or uncertain commit is `unknown`, never replayed automatically.

For a document read, the agent supplies a separate local absolute `downloadPath` (the equivalent of `--out`). APC
writes with mode `0600` through an atomic temporary-and-rename operation and refuses if the destination already exists;
it returns only `{download: {path, size, sha256, contentType}}`, never bytes. A download is therefore not an overwrite
operation and its digest is the evidence the agent can retain.

### A PDF as proof

Some sites answer a booking with nothing but a document number, and the only place the caller's own reference comes back is
the receipt, a PDF. `document` on a read turns such an answer into `{pages, text}`, and `contains` looks for the reference
in the text. A complete map (a made-up site):

```yaml
schema: apc-mapped-site.v1
site: example-dock
origins: [https://dock.example]
limits: { timeoutMs: 20000 }
operations:
  booking.receipt:
    description: The receipt of the booking just made
    input: { reference: { type: string, pattern: "^[A-Z]{2}-[0-9]{5,10}$" } }
    request: { method: GET, url: "https://dock.example/receipt", query: { id: "{{vars.documentId}}" } }
    document: { from: body, encoding: base64 }
    expect: { status: 200 }
  book:
    kind: write
    input: { reference: { type: string, pattern: "^[A-Z]{2}-[0-9]{5,10}$" } }
    steps:
      - name: commit
        request: { method: POST, url: "https://dock.example/book", form: { reference: "{{input.reference}}" } }
        follow: true
        commit: true
        expect: { status: 200, contentType: html }
        extract: { documentId: { from: html, input: documentId, pattern: "^[0-9]{1,12}$" } }
        readBack: { operation: booking.receipt, expect: { text: { contains: "{{input.reference}}" } } }
```

If the page the commit lands on names an older booking, that receipt does not hold this reference: the outcome is
`unknown`, never `ok`, and the commit is not sent again.

**Where the PDF is.** One of:

| `document` | The answer |
|---|---|
| `{from: body}` | the PDF itself |
| `{from: body, encoding: base64}` | the PDF as base64 text. White space and line breaks inside it, a byte-order mark before it and one pair of double quotes around it (a JSON string) are allowed |
| `{from: json, path: a.b, encoding: base64}` | JSON with the PDF as base64 at that path. White space and line breaks inside it are allowed |

The map says how to read the answer; the content type does not matter (base64 sent as `text/html` is read all the same)
unless `expect.contentType` asks for one. What comes out must begin as a PDF and have its end mark. Base64 without its
padding, in the URL alphabet, or behind a `data:` prefix is not read.

**Where it may stand.** On a read with one `request` (not `pages`, not a write), or on a GET step before the commit. Never
on the commit, and not after it: there the receipt is the `readBack`. A `readBack` on a document must have
`text: {contains: …}` with an `{{input.…}}` in it; a page count or the document's own number would be true of any receipt.

**What the tests see.** `status`, `contentType`, `header`, `url`, `location` and cookies are the answer's. `json` is
`{pages, text}`; `body` and `noBody` look at the text, and so does a step's `extract` (`{from: body, regex: "Pieces ([0-9]+)"}`).
In the text each line of the page is a line, top to bottom, with one space between two pieces; pages are apart by an empty
line. On a page that is stored turned, the pieces may come in another order; each piece is whole.

`fail` and `session.loginRequired` come first and look at the answer as it came. If it does hold a PDF, those of them that
test `body` or `noBody`, or take any HTML or text `contentType`, do not apply: it is not a page. They never see the words of the PDF: to refuse a
receipt that says VOID or REJECTED, put `noBody` in the read's `expect`. With `from: json` a `body` or `noBody` test does apply,
to the JSON without the file. Without `expect.status` only a 2xx answer is taken (`document_not_2xx`). A login page in the
receipt's place is judged in full: a lost session where the map knows it, otherwise no proof.

**What `contains` finds.** The value exactly as written, upper and lower case included, never as a pattern; a run of white
space counts as one space on both sides. It must have at least 4 characters, and so must each `{{…}}` in it; a shorter or
empty one is never found, so give the input a `pattern` that refuses it before anything is sent. It must stand between two
**borders**. A border is the start or end of the text, a space or line break, or one of `( ) [ ] { } < > " ' | ; , . : ! ? # =`
(and curly or angle quotes) that is not itself followed by a letter or digit: `(1234),` and `1234.` hold 1234, `1234.5` does not.
Before the value, a label may end in `:`, `#` or `=` (`Ref:1234`, `Ref#1234`), but not after a digit (`12:1234`).
Letters, digits, hyphens, `_`, `/`, `\`, `$`, `*` and anything else are no border: 1234 is not in `12345`, `A-1234-B`, `1234/2` or `##1234`.

- Found: a reference the page draws in several pieces or fonts that stand together as one word; words of a value that
  are on two lines (`PO 5566` with the break at its space).
- Not found: a reference broken inside by a line end, with or without a hyphen; one set with wide gaps between its
  letters; one that is only in a picture or a bar code; one written in another case or with other hyphens.
- Not found: text in a font that names no letters. A font needs a named encoding, a ToUnicode entry, or an embedded font
  with its letter table or glyph names. With none of them the reader gets wrong letters.
- Found between two single asterisks, as the text of a Code 39 bar code stands: `*1234*`.
- Not found: a value that touches its neighbour. Two pieces of a page less than about a sixth of the letter size apart are
  one word to the reader (`Document40718263`, `40718263kg`), whatever their fonts or colours. Name what touches it:
  `contains: "Document{{input.reference}}"`. A check digit that touches it cannot be named.
- Found, although it should not be: a longer number that the page itself breaks without a hyphen, breaks inside a table
  cell, sets with wide gaps or writes with a space reads as two words. A label before the value keeps out other numbers of the
  page (`contains: "Reference: {{input.reference}}"`), but not a longer number that begins with the value
  (`Reference: 4500 123456` holds 4500). Give the input a `pattern` with one fixed length.
- `contains` says that the receipt names the value, not that the booking was accepted. Ask for a second value (the day, the
  time) or refuse a word in the read's own `expect`: `{status: 200, json: {text: {contains: "{{input.time}}"}}, noBody: "REJECTED|VOID"}`.

Not found always means `unknown` after a commit. The receipt is read once: one that the site makes only later is not waited
for, and if the session ends between the commit and the receipt, the document's number is gone with it. The proof is as
good as the reference: use one that no other booking has. Text on the page that nobody can see (white, behind a picture)
counts as text.

**When there is no proof.** The reason of the read, also as `readBackReason` beside `read_back_missing` after a commit:

| Reason | Outcome of a plain read |
|---|---|
| `document_not_2xx` (no `expect.status` in the map, and the answer is not 2xx), `document_missing` (no text at the JSON path), `document_bad_base64`, `document_not_pdf`, `document_cut_off`, `document_damaged`, `document_locked` (asks for a password), `document_no_text` (no text on any page: a scan), `document_too_many_pages` (over 100), `too_large` (over the read's `maxBytes`, or over 50 MiB) | `unexpected_page`, decided by the site |
| `document_timeout`, `document_parser_stopped` | `unavailable`, decided by APC |

The PDF is read in a process of its own that ends with the reading. Reading may take as long as one request
(`limits.timeoutMs`). There is no OCR. A document with a scanned page among others is read by the pages that have text, so a
`noBody` or `not` test says nothing about the scanned one.

**What stays inside.** The document's bytes and text are in no reply, log, audit line or session record. A plain run of
such a read answers `{pages: N}`, and `result` is refused beside `document`. Only what the map captures with `extract`
goes on, under the rules of every capture (`secret: true` keeps it out of the reply). To hand the file to the caller, map
a second read with `result: {as: bytes}`.

An engine without this feature refuses the map: `unknown key "document"`.

### Person gates, money, codes, and browser-required steps

Booking and other commits do not ask a person on every invocation. A `review` is information for the agent and
`continueRun` proceeds without a repeated human prompt. A money operation is marked `money: true`. With
`broker.paymentMode: off` (default), the agent runs it under the same one-commit, read-back, and unknown rules as other
mapped writes. With `ask`, `pin`, or `remember`, it returns `needs_browser` before sending anything and directs the agent
to the ordinary browser session; the existing Relay/payment mechanism applies there.

### A sign-in with a code step

Many sites ask for a code after the password: one they send to the person's phone or mail, or one an authenticator
makes. The map says so with a code step (the skeleton above has one); this is what happens, for the person at the
command line and for an agent using `op: site`.

**The map.** The step that sends `{{otp.code}}` declares `needs: otp`. Its `fail` rules name the site's two answers —
`code_refused` ("did not match") and `code_expired` ("has expired", "sign-in has ended"); both stop as `mfa` with that
reason, and neither ever latches by itself. `sentTo` is a short template over what the page says about where the code
went, masked as the site shows it (`"sent to {{vars.masked}}"`); a whole number there shows nothing. `retry` names the
steps a person would redo before trying again: after a refused code the form again (a fresh token); after an expired
one, asking the site for a new code. Those steps are in `steps` like any other and run **only** as retries, never on the
way down. With `needs: {otp: vault}` the setup key held in the login itself (field `otp`, as an import leaves it), else the
site's own one-time-code entry in the vault (an entry of type `totp-seed`,
bound to the same site as the login) makes the code as the step is sent, and nobody is asked.

**Where the password lands.** With a device the site remembers, the password lands signed in and there is no code to
give. So the password step's `expect` accepts both pages (`anyOf`), its captures of the code form are `optional: true`,
and the code step carries `when: { url: { path: /the/code/page } }`: passed over when the password did not land there.
`session.keepCookies: [device]` keeps the site's "remember this device" cookie across sessions (encrypted with the
site's record; `apc site remove` deletes it); tick the site's remember box only if the map says so.

**What APC does.** The sign-in stops at the code step with `mfa`, `reason: code_needed`, a `challenge` (the ask's
reference, 16 characters or more) and `needsCode: { sentTo }`. The password was sent once and one message went (where
the site sends them); nothing more is sent until a code comes. The ask stands for ten minutes.

**The person, at the command line:** read the code where the site sent it, then

```
apc site signin SITE --login REF --otp-stdin --challenge CHALLENGE
```

and type the code when asked. `CHALLENGE` is on the `mfa` line. Without `--challenge`, the one ask standing is taken as
the one answered. A read while the ask stands answers `mfa` again with the same `challenge` and sends nothing.

**An agent (`op: site`):** the read comes back `mfa` with `challenge` and `needsCode.sentTo`; tell the person what it
says and wait for the code. Then send the same command again with two more parameters, `code` and `challenge` (the
reference from the `mfa` reply). With `operation`, the sign-in continues and the task runs; with no `operation`, the
sign-in is all:

```
{ "op": "site", "site": "example", "operation": "orders.list", "input": {...}, "code": "123456", "challenge": "..." }
{ "op": "site", "site": "example", "code": "123456", "challenge": "..." }
```

A code without its `challenge` is `invalid_parameters`. Never put a code anywhere else: not in a result, a log,
History or a message beyond the person it came from.

**What can come back, and what to do:**

| Reply | Meaning | What to do |
|---|---|---|
| `mfa`, `code_needed`, `latched: true`, `challenge` | the ask | give the person `needsCode.sentTo`; wait for the code |
| `mfa`, `code_refused`, `tries: 1`, not latched, same `challenge` | the site did not take the code; the steps in `retry.code_refused` ran | one more try: ask the person to read the code again |
| `mfa`, `code_refused`, `tries: 2`, `latched: true` | two tries spent: APC stops. A third is not sent, whatever hands it in (sites lock accounts) | a person decides: `apc site clear SITE`, then a new sign-in asks again |
| `mfa`, `code_needed`, `again: true`, same `challenge` | the code had expired; the steps in `retry.code_expired` ran and the site sent a new code | the person reads the new message; hand it in with the same `challenge` |
| `mfa`, `code_expired`, not latched | the code had expired and the map names no way to ask again, or the site's challenge ended, or the ask's ten minutes passed | a new sign-in asks again |
| `mfa`, `code_stale` | the code named another ask: a new challenge began. The reply carries the one standing | use the standing `challenge`, with the code the person has now |
| `unknown`, `sent: true`, `latched: true` | a request carrying the password or the code may have reached the site and the answer was lost | nothing is sent again by a read; a sign-in of one's own goes on |
| `refused`, `otp_absent` / `otp_ambiguous` | with `needs: {otp: vault}`: no one-time-code entry for the site, or two | a person adds or names the entry; the next sign-in clears by itself |
| `signed_in` | done | carry on |

**Left out on purpose:** the phone tap ("tap yes in the app"). A site that only taps cannot be answered here: with
`needs: otp` the step is for a code a person can read and type.

If a task cannot
be completed over HTTP because the next action requires page JavaScript, the stop is `needs_browser` with the named
step/operation; APC does not pretend that a guessed HTTP request succeeded.

### Whole-task stop meanings

Every step reply retains `decidedBy` (`site`, `apc`, or `network`) and, where known, `step`:

| Stop | Meaning |
|---|---|
| `review` | Prepared response is held as information; no commit has been sent. Continue with the same input. |
| `needs_browser` | The site requires a browser action/script not represented by the map. No guessed request was sent. |
| `unexpected_page` | A response failed `expect`, extraction, or the map's declared shape. |
| `refused` | APC rejected the map/input/row choice/approval before claiming completion. |
| `unknown` | A commit may have reached the site, or its read-back is missing/different. Inspect the site before using the guarded `again` path. |
| `unavailable` / `rate_limited` / `budget` | Network/site ceiling or pacing stopped the run; retry only under the existing limits. |
| `mfa` / `challenge` | The site requires a code or human/browser challenge; no task completion is claimed. |

## Letting an agent use it

Off by default. Turn on **Run mapped sites without browser** in the app (`apc`, Settings, APC engine). From then on an
agent that opens an address of a site you installed is told, before a browser starts, which operations it can run instead:

```
apc '{"op":"site","site":"example","operation":"orders.list","input":{"from":"2026-12-01"}}'
```

- It is offered only for sites you installed and logins you allowed. With several possible logins APC asks which one.
- The agent can still ask for the page itself, with `"page": true`.
- A map that names `signIn.browser` gets a browser session for the sign-in only. A read is then run and returned. A write
  is not sent by itself after a sign-in: the agent has to send it again.
- Sign-in steps in a map (`signIn.steps`) are done by the broker, with no window. Only a map that names `signIn.browser`
  uses a browser for it.
- If APC cannot tell whether a write arrived, the same write is refused with `earlier_attempt_unknown` on both
  `apc site run` and the agent route until somebody has looked and sends it again on purpose with `--again`. The guard
  is held in mapped-site state, so changing from the agent route to the CLI does not bypass it.

## Letting APC learn from visits

Off by default. A person can turn on **Learn from visits** beside the browserless mapped-site switch in the local APC engine
settings (`apc`, Settings, APC engine). Learn from visits. APC remembers which reads a site answers while you or an agent use it,
and sends the site a few requests of its own to check them. It also keeps a task it saw you do there as a draft: a draft sends
nothing by itself and runs only after you have added it. It keeps your sign-in for those sites, encrypted on this computer, to
run them later without a browser. See or delete what it learned: `apc site list`, `apc site remove`.

Reads are checked by requests of APC's own. A learned read stays a candidate until independent browser/plain checks agree; it is
not offered while it is being proved. A task is different: it is only kept as a draft, for you.

### Letting APC learn a task

A task done once in the browser can be run again without one.

What a person does, from the switch to the repeated task:

1. Turn on **Learn from visits**. Sign in and do the task as always: type the boxes, press the button that sends it, and stay
   on the page until the site has answered.
2. Close the page. APC keeps what it saw as a draft, one per task. `apc site drafts` lists them:
   ```
   {"ok":true,"drafts":[{"site":"learned-37fd7f61af1de434","login":"keevault://…","operation":"book","state":"ready",
     "notReadyBecause":[],"inputs":["from","to","date","seats"],
     "confirmation":"Booked: {{input.from}} to {{input.to}} on {{input.date}}, {{input.seats}} seats"}]}
   ```
   `state` is `ready` or `observed`; an observed draft names why in `notReadyBecause` (below). `inputs` are the task's inputs as
   the page's boxes are named, in the order you met them; `confirmation` is the site's answer with your values as names.
   On a site whose map is yours the draft stands under that site's name; on any other site under `learned-…`, as listed.
3. Look before you trust it. `apc site draft SITE --login REF --draft book` shows the draft's steps, its reasons, the map it
   would become, and what its ok will rest on:
   ```
   "proof": {"by":"site_answer","note":"APC takes the site's own answer as proof. It does not look a second time."}
   ```
   `by` is `read_back` when APC reads the record back after the write and matches what you typed, or `site_answer` when the
   site's own answer is the proof. **APC takes the site's answer as proof.** A site that says yes and did nothing is not caught
   by it; the sentence says so before the install, and every ok reply says which of the two it rests on (`confirmedBy`).
4. Install it by your word only: `apc site add-draft SITE --login REF --draft book`. It becomes part of the site's map when
   there is one (the site's sign-in and reads stay), else a map of its own; `--name` gives the operation another name when
   the site already has one so called. The sign-in you did is learned with the task when it was seen whole, so the task
   signs in by itself later, also after a sign-out. An observed draft is refused: `task_draft_not_ready`, because …
5. Run it without a browser, with other values:
   ```
   apc site run SITE book --login REF --input '{"from":"Cedar Point","to":"Lakeside","date":"2027-02-03","seats":"4"}'
   {"ok":true,"outcome":"ok","confirmedBy":"site_answer"}
   ```
   Name the inputs as `inputs` says; a wrong name is refused with the right ones beside it (`unknown input "seats": this
   operation takes from, to, date, packages`). `outcome` is `ok`, a refusal by name (nothing sent), or `unknown`: sent and
   not answered, never sent twice, run again on purpose with `--again` after somebody has looked.

#### Not ready, because

An observed draft is kept and never installed; `notReadyBecause` says why, and what to do:

| reason | what it means | what to do |
|---|---|---|
| `no_observed_commit` | no press was seen that sent the task | press the button that sends it, once |
| `no_typed_input_in_the_commit` | the send carried nothing you typed | nothing to repeat yet |
| `form_page_not_observed` | the address of the form that was sent was not seen | do the task from the page it lives on |
| `body_kind_not_replayable` | the send is neither a form nor JSON | not learnable yet |
| `file_upload_not_replayable` | the task uploads a file | not learnable yet |
| `no_confirmation_line` | the page showed no line naming what you typed after the send | stay on the answer page; a task without an answer line is not learnable yet |
| `confirmation_names_no_input_of_the_commit` | the answer line names nothing the send carried | the line is about something else; not learnable yet |
| `confirmation_misses_inputs` | the answer line names some of what you typed, not all (`confirmation.missing` says which) | half a proof is none; not learnable until the site's answer covers the value |
| `input_names_ambiguous` | one typed value under two names, so one box cannot be told from another | teach the task again with a different value in each box |
| `input_field_unnamed` | a box you typed in has no name on the page | not learnable yet |
| `field_source_not_observed` | a field of the form was filled by the page, not by you | not learnable yet |
| `token_source_not_observed` | a token in the send did not come from the form's own hidden inputs | not learnable yet |
| `acts_on_one_record` | the page has one form per record and the record is not an input | use the row's own box and button, so the record is named |
| `record_ambiguous` | two rows answered the same words | name the row more precisely when you teach it |
| `record_name_taken` | the record's name equals a typed box's name | not learnable yet |
| `sign_in_not_learned` | the sign-in you did was not seen whole: a code, a choice of account, a captcha, two pages, or a password box the vault did not fill | the task needs a sign-in of your own or a map that has one; APC keeps the draft and installs nothing |

## What is kept, and removing it

A new installation has no maps and no site state. Under `<broker state>/mapped-sites`: the maps you installed, the task drafts,
one encrypted session record per site and login, and the audit file. `apc site signout SITE` drops a session, `apc site remove SITE`
the map, its drafts or learned records. A draft keeps the requests as names (`{{input.from}}`), the inputs' names, the answer line and
the map it would become, sealed on disk; never a typed value, a token or a password, which stay in the session's memory only.
A single draft cannot be removed alone, and a ready one is consumed when it is installed; on a site whose map is yours, `apc site remove`
removes the map too. Turning either switch off leaves existing state in place and gives agents the ordinary browser way back.
