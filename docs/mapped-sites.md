# Mapped sites: run a pre-mapped site without a browser

A mapped site is a reviewed description of a website's sign-in and of the operations an application needs from it.
A person installs it once. After that APC signs in with the vault's values by itself, without a browser where the map
describes the sign-in and through a short browser session where the site needs one (see "A sign-in that needs a browser").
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
| `mfa` | the site asked for a code or another step; `apc site signin SITE --otp-stdin` continues | yes |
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
      expect: { status: 200, url: { host: www.example.com }, cookie: session }
session:
  loginRequired: [{ status: 401 }, { status: 302, location: { host: login.example.com } }]
operations:
  orders.list:
    description: Orders in a date window
    input: { from: { type: string, pattern: "^\\d{4}-\\d{2}-\\d{2}$" } }
    request: { method: GET, url: "https://www.example.com/api/orders", query: { from: "{{input.from}}" } }
    expect: { status: 200, contentType: json }
    result: { as: json, select: items }
    limits: { minIntervalSeconds: 300 }
```

**Placeholders:** `{{login.NAME}}` (vault values; credential origins only, never in a URL), `{{otp.code}}` (a step with
`needs: otp`), `{{input.NAME}}` (operation inputs, URL-encoded in a URL by default), `{{vars.NAME.path}}` (captured
values), `{{secret.NAME}}` (captured secrets, masked everywhere), `{{pkce.verifier}}`, `{{pkce.challenge}}`,
`{{random.uuid|hex|state|nonce}}`, `{{now.ms|s|iso}}`. Filters: `| url`, `| form`, `| base64`, `| base64url`, `| json`,
`| lower`, `| upper`, `| trim`, `| raw`.

**Request bodies:** `form` (URL-encoded), `json` (a placeholder that is a whole string keeps its type), `jsonFrom` +
`jsonSet` (send a captured JSON document back with fields set, for callback-style sign-ins), or `body` + `contentType`.

**Captures** (`extract`): `from: body` + `regex` (+ `group`, `parse: json|jwt`), `json` + `path`, `html` + `input`,
`header` + `name`, `cookie` + `name` (secret by default), `url` / `location` (+ `query`), `var` + `path`. Add
`secret: true` to keep a value only in custody, `pattern` to validate it and `optional: true` to allow it to be absent.

**Tests** (`expect`, `fail[].when`, `session.loginRequired`): `status` (numbers or `"4xx"`), `contentType` (`json`,
`html`, `text` or a prefix), `header`, `location` / `url` (`origin`, `host`, `path`, `pathPattern`), `cookie`, `noCookie`,
`json` (path to a value, or `{exists, not, in, pattern, type}`), `body` / `noBody` (patterns). `fail` rules come first
and name an outcome; then the engine's own rules (429, 5xx, bot walls); then `expect`.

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
  account a site writes 712345 and a person enrols 0712345). **`anyOf: [test, test]`** (2 to 4): the answer meets one of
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

## Letting an agent use it

Off by default. Turn on **Run mapped sites without browser** in the app (`apc`, Settings, APC engine). From then on an
agent that opens an address of a site you installed is told, before a browser starts, which operations it can run instead:

```
apc '{"op":"site","site":"example","operation":"orders.list","input":{"from":"2026-12-01"}}'
```

- It is offered only for sites you installed and logins you allowed. With several possible logins APC asks which one.
- The agent can still ask for the page itself, with `"page": true`.
- A site that signs in through a browser gets a short one for the sign-in only. A read is then run and returned. A write
  is not sent by itself after a sign-in: the agent has to send it again.
- With the vault's transfer protection on, as it is by default, use a map that signs in through a browser
  (`signIn.browser`): the vault then fills the site's own form under the same rules as in any other session. Sign-in
  steps without a browser (`signIn.steps`) are refused with `broker_relay_required` while that protection is on.
- If APC cannot tell whether a write arrived, the same write is refused with `earlier_attempt_unknown` until somebody has
  looked and sends it again on purpose.

## Letting APC learn a read

Off by default. A person can turn on **Learn site reads from visits** beside the browserless mapped-site switch in the local APC engine settings. Learn site reads from visits. APC remembers which reads a site answers while you or an agent use it, and sends the site a few requests of its own to check them. It keeps your sign-in for those sites, encrypted on this computer, to run them later without a browser. See or delete what it learned: apc site list, apc site remove. It never keeps typed values, cookies, credentials or answer bodies in the learning records.

The person can inspect learned entries with `apc site list` (they are marked `learned`) and remove them with `apc site remove SITE`. A learned read stays a candidate until independent browser/plain checks agree; it is not offered while it is being proved.

## What is kept, and removing it

A new installation has no maps and no site state. Under `<broker state>/mapped-sites`: the maps you installed, one encrypted
session record per site and login, and the audit file. `apc site signout SITE` drops a session, `apc site remove SITE` the map or learned records.
Turning either switch off leaves existing state in place and gives agents the ordinary browser way back.
