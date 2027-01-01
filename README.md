# Protocolis

**A just-in-time web compiler for AI agents.** On the first visit to a site, Protocolis turns the live page into operations your agent can call. After each action, it checks what changed. No site-specific scripts or recorded walkthroughs required. A built-in password broker signs your agent in without showing it the password, and a local history keeps what was done.

[Install](#use-the-engine) · [Broker](#the-broker) · [Audit trail](#work-you-can-check) · [Try it offline](#try-it-offline) · [How it works](#how-it-works) · [Benchmarks](#benchmarks) · [Paper](https://protocolis.co/paper/) · [Licensing](LICENSING.md)

[![Two recorded drags from e2. The pawn snaps back after a three-square move to e5 and stays on e4 after a two-square move.](docs/pawn.gif)](https://protocolis.co/media/chess.mp4)

**The browser performed both drags. Only one moved the pawn.** Protocolis can tell which one worked without knowing a single rule of chess.

On long tasks in tool mode, Protocolis Adaptive completed **40 of 50** matched runs and Browser Use in tools mode completed **19**. With a small model in agent mode, Protocolis Adaptive completed **61%** (11 of 18) and Browser Use's own agent **17%** (3 of 18). Protocolis checks the outcome of every action itself, so a run does not depend on the model noticing its own failures. [How these were counted](#benchmarks).

## What Protocolis is

- **A tool and an agent.** In tool mode, your agent sends operations, such as `apc --session work '{"op":"navigate","url":"https://example.org/","then":"describe"}'`, and Protocolis runs them. In agent mode, `apc drive TASK` runs the task inside the engine, in [Standard or Adaptive](#benchmarks).
- **Not limited to what it compiles.** When no compiled operation shows what is needed, the model can run its own JavaScript in the page with `eval`: at most 4 KiB of source and 10 seconds a call, answered as plain data. The model makes the choices, so a stronger model gets more from the same engine.
- **No site scripts to maintain.** In the browser, Protocolis reads the live page on every command and works on kinds of controls (buttons, fields, lists, grids), never on one site's layout. It ships no site-specific scripts or adapters. Site maps are optional, and a map needs an update when the site changes what it describes.
- **The engine decides whether an action worked.** It compares what the page shows before and after each action and records the result itself: the state changed, nothing changed, or unknown when the evidence is missing. The one exception is Lean, an opt-in fast mode whose answers are marked unverified.
- **Source-available, not open source.** Protocolis is licensed under [BUSL 1.1](LICENSE). Each published version converts to AGPL-3.0-only after four years.

## Try it offline

With Node.js 24 or 26, run this from the repository root. It passes two recorded drag replies through the engine’s [verdict logic](src/pure/act-record.mjs). No package install, browser, model or account required.

```sh
node examples/pawn.mjs
```

```text
e2 → e5   dragged=true   observed=e2   noEffect
e2 → e4   dragged=true   observed=e4   state
```

The three-square move snapped back to e2 (`noEffect`). The two-square move reached e4 (`state`). Now remove just the board observation, keeping every other field, including the success flag.

```sh
node examples/pawn.mjs --without-board
```

Both verdicts become `unknown`. Even the legal move needs evidence.

The [example](examples/pawn.mjs) uses [drag replies](examples/pawn.json) from a November 2026 Chess.com test. Each move gave the same result in six separate games. [Watch the 24-second animated replay](https://protocolis.co/media/chess.mp4).

## How it works

Once the board is open, the agent can ask for a move using the labels printed on the board.

```json
{"op":"drag","phrase":"e2","to":"e4"}
```

1. **Compile.** Protocolis reads the live page and turns its controls, labels and layout into operations with typed arguments. Compilation takes no model calls. Your agent chooses the operation.
2. **Act.** The [grid reader](src/pure/axis-grid.mjs) finds the rows and columns by their labels and spacing. It resolves `e2` and `e4` without a Chess.com adapter.
3. **Verify.** The [drag operation](src/browser-page-grid.mjs) tracks the piece until the board settles. Protocolis compares its final position with the requested square.

## The Broker

[![The Broker with its demo vault open on the entry IRS · Personal Tax. The password is hidden.](docs/broker.jpg)](docs/broker.jpg)

<sub>The demo vault. The see-through left column is from our own Linux build; in the app you download it is solid.</sub>

Your agent needs to sign in. It does not need your password. The Broker keeps logins, cards, addresses, API keys, passkeys and one-time-code secrets in an encrypted vault on your computer, and fills them into the page itself. Your agent asks for a login by name and gets back what the page shows next, not the password.

- **In your terminal or in a window.** `apc broker` runs the whole vault in your terminal, with no window needed. `apc viewer` and `apc desktop` open the same vault as an app.
- **Secrets for terminal commands.** `apc credentials fill` hands a saved password or key straight to a command, on its standard input or typed at the prompt it shows. Your agent only learns whether the command worked: the secret is not in the command line, the environment or the reply. For now this needs the transfer gate set to Off in Settings. With it on, nothing is handed over.
- **Cards too.** At a checkout your agent picks a saved card and address by name and never sees the card number or security code. By default it can pay without asking you. To approve each purchase once, set **Payment details release** to **Ask me once per purchase**.
- **You set the rules.** Choose who approves the release of a secret: nobody, a review by rules or a model, or you with a PIN. A login can be locked to its own site.
- **Codes.** When a site asks for a code from an authenticator app, the Broker types it itself if the code's setup key is saved with the login. Your agent sees neither the key nor the code. If the site sent the code by text or email, your agent asks you for it.
- **Already signed in? Your agent uses it.** If a session on the same site is signed in and no other agent is using it, your agent goes on there instead of signing in again. If somebody else's login is open, it starts a session of its own. Turn it off with **Use an open session that is free** in Settings.
- **Stay signed in.** Some sites sign you out when nothing happens for a while. Turn on **Keep signed-in sessions awake** in Settings, and Protocolis stays in touch with the site while an open session isn't being used: for an hour, four hours or until it's closed. You can leave out sites, such as your bank.
- **Bring what you have.** Import from Chrome, Edge, Brave, Firefox, Safari, Bitwarden, 1Password or LastPass. A KeePass or KeePassXC vault opens as it is, and you can export again whenever you like.

To look around first, run `apc viewer` and choose **Demo**.

## Work you can check

An agent that says "done" is not a receipt. For invoices, orders, bookings and filings, you need to know what happened, and when nobody can know, you need to hear that too.

- **Three answers, not one.** Protocolis compares the page before and after each action. The result is confirmed, nothing changed, or unknown. It does not turn a missing answer into a success.
- **No blind second try.** If a booking or payment on a mapped site is cut off halfway, it is reported as unknown and never sent again by itself. On an ordinary page, a second press in the same session on an order that was already sent and has not changed is held back.
- **A record for the books.** `apc history` lists what your agents opened, clicked, filled in, sent, uploaded and downloaded, with the time, the site and how it ended. Export it as a web page, a spreadsheet or JSON lines.
- **Edits show.** `apc history check` tells you whether a record was changed after it was written or a file is missing. Someone who controls the whole computer could still rewrite all of it, so keep an export elsewhere if you need one that cannot change.
- **Nothing secret in it.** Passwords, card numbers, codes and typed text are not stored in the history.

## Sites it already knows

A first visit needs a browser. The hundredth lookup shouldn't.

- **Mapped sites.** Install a map of a site once, and your agent runs its lookups, downloads and whole tasks, such as a booking, without clicking through the pages. The Broker signs in from your vault by itself, with no window to open. Unless you turn the vault's protection off, it does that only on the login's own site. It keeps to the limits in the map and contacts only the addresses the map names. [How to write a map](docs/mapped-sites.md).
- **Auto-mapping.** With learning turned on, Protocolis notices which lookups a site answers while your agent works and checks each one. What passes can then run without a browser, once mapped sites are turned on.
- **Show it once.** Do a task once in the browser, such as a booking, and Protocolis keeps it as a draft: the form, the sign-in and the line the site shows when it worked. Add it with `apc site add-draft`, and, with mapped sites turned on, your agent can do it again with other values, without a browser. If anything was unclear, the draft says what is missing and is not offered.

For your agents, both are off until you turn them on under **Settings, Engine and speed**. `apc site list` shows what is installed or learned, and `apc site remove` deletes it.

## Where this matters

Your agent submits an invoice on a supplier portal it’s never seen. The page goes blank. **Did the invoice go through? Is it safe to try again?**

Have the agent look for a submitted record with the right invoice ID. If it can’t find one, it can flag the invoice for review before risking a duplicate.

- **Finance.** Send invoices, fetch statements and tax documents, and keep a dated record of each step.
- **Commerce.** Place orders and check their status, with the card number out of the model’s sight and a guard against ordering twice.
- **Operations.** Look up shipments, bookings and documents on portals that have no API, again and again. Once a site is mapped, most of that needs no browser.

## Use the engine

Install the [Protocolis CLI](https://www.npmjs.com/package/@protocolis/engine) with Node.js 24 or later.

```sh
npm install -g @protocolis/engine
apc --version
```

The install also brings the default models: the challenge solver and the document scan set, about 1.3 GB, each checked against its pinned size and SHA-256. npm 11 runs a package's install script only when allowed, so use `npm install -g --allow-scripts=@protocolis/engine @protocolis/engine` to fetch them during the install; otherwise the first `apc` command fetches them in the background. `apc models install` fetches them at any time, `apc models status` reports them, and `APC_SKIP_MODELS=1` skips them. The optional second table reader, Nemotron Parse (about 9.4 GB with its Python environment), is installed only by `apc models install nemotron`, which states its size and asks first.

Once the CLI is installed, run `apc --accept-terms` to review the [license](LICENSE) and [CLI terms](TERMS.md). Then run `apc setup`, which downloads the pinned browsers the engine drives (about 850 MB with the account browser) and the default models; a machine without them cannot open a page. Choose either interface for the same local vault.

On a bare Linux, a server or a container, Chrome needs a few system libraries first: `npx playwright install-deps chromium` (asks for sudo).

| Command | What opens |
| --- | --- |
| `apc broker` | The Broker in your terminal |
| `apc credentials` | Hand a saved secret to a terminal command without showing it to your agent |
| `apc viewer` | A local web interface at the URL printed by the command |
| `apc desktop` | The same in a window of its own (Windows x64, Linux x64, Apple silicon) |
| `apc history` | What your agent did: list, show, export and check |

History shows what your agent did: the pages it opened, what it clicked, filled in, uploaded or downloaded, and its sign-ins, with the time, the site and whether it worked. Looking around, such as reading or scrolling a page, is not listed. If more than one agent works for you, it shows which program did what, by the name the program gives itself. Open it in the app or run `apc history`. You can filter it, export it as a web page or a spreadsheet, and run `apc history check` to see whether a record was edited or a file is missing. It stays on your computer. What you or the agent typed is not stored, and neither are passwords, card numbers or codes. [How it works and what the check can show](APC_CLI.md#action-history).

Already have your passwords somewhere else? Open **Vaults** in the app, choose **Import passwords** and pick the file you exported from Chrome, Edge, Brave, Firefox, Safari, Bitwarden, 1Password or LastPass. You see what is new, what you already have and what differs before anything is saved. Nothing you have is overwritten: if a password differs, both are kept and the new one is marked. Your agent can prepare the import for you: it names the file, never sees a password, and nothing is saved until you approve it with your PIN. (If you turned the vault's transfer protection off, nobody is asked.) Passkeys stay where they are. Afterwards, delete the exported file, because it holds your passwords in plain text. A KeePass or KeePassXC vault needs no import and opens as it is.

The browser interface and the desktop app come with the npm package. The failure log is on by default and local only. It records classes and masked sites, with no page or typed text. Run `apc failures off` to disable it.

### Use it from an MCP client

`apc mcp` runs Protocolis as an MCP server over stdio, so any MCP client can use the engine. It is listed in the [MCP Registry](https://registry.modelcontextprotocol.io/) as `io.github.protocolis-labs/engine`.

```sh
claude mcp add protocolis -- npx -y @protocolis/engine mcp    # Claude Code
codex mcp add protocolis -- npx -y @protocolis/engine mcp     # Codex
```

Or in a client's JSON configuration: `{"mcpServers": {"protocolis": {"command": "apc", "args": ["mcp"]}}}`.

| Tool | What it does |
| --- | --- |
| `protocolis_run` | Runs one operation, or a list, in a named browser session that stays open between calls |
| `protocolis_help` | The engine's reference, by topic |
| `protocolis_drive` | A whole task in agent mode (needs a model key in Engine settings) |
| `protocolis_status` | This install's readiness |

Every tool call runs this install's own `apc`, so the replies, checks and settings are the CLI's. Accept the terms once first: `apc --accept-terms` in a terminal, or, if you have read them, `PROTOCOLIS_ACCEPT_TERMS=1.0` in the client's configuration for this server. Until then each tool answers with the terms notice; the agent cannot accept them for you.

## Benchmarks

Protocolis ran in two ways in each comparison:

- **Protocolis Standard:** the agent's model picks every step. Only compiled operations sit between the model and the page.
- **Protocolis Adaptive:** the default. It works in gears. A small choice model takes the routine steps (1st gear). With an OpenRouter key, a compact hand-back model answers next (2nd gear). The agent's model takes the rest (3rd gear). Protocolis runs and checks every step whichever gear chose it.

**Tool mode, long tasks.** An outside agent drove each browser tool. On the same 50 task and model combinations, Protocolis Adaptive completed **40** runs and Browser Use in tools mode completed **19**.

| Browser tool | Completed | Rate |
| --- | ---: | ---: |
| Protocolis Adaptive | 40 / 50 | 80% |
| Protocolis Standard | 39 / 50 | 78% |
| Playwright MCP | 20 / 50 | 40% |
| Browser Use (tools mode) | 19 / 50 | 38% |
| Browser Harness | 14 / 50 | 28% |

We measured earlier builds in November 2026. We included every long task and model combination with a result for all five tools. That covers 20 distinct tasks across three models. WebJudge scored completion. Every Protocolis run started with no memory of the site.

**Agent mode, long tasks, small model.** Each system ran its own agent on Claude Haiku 5.5. On the same 18 tasks, Protocolis Adaptive completed **11** and Browser Use's agent completed **3**.

| Agent | Completed | Rate |
| --- | ---: | ---: |
| Protocolis Adaptive | 11 / 18 | 61% |
| Protocolis Standard | 9 / 18 | 50% |
| Stagehand | 5 / 18 | 28% |
| Browser Use (agent) | 3 / 18 | 17% |

<details>
<summary>Recompute the table from the published results</summary>

The [replication kit](https://github.com/kingyervannnn/protocolis-replication-kit/tree/35a161571e91a78fcabb46038559e8cecee715d0) contains 3,443 recorded outcomes across all task sets. Download [outcomes.csv](https://raw.githubusercontent.com/kingyervannnn/protocolis-replication-kit/35a161571e91a78fcabb46038559e8cecee715d0/outcomes.csv) into the repository root and run the [counting script](examples/matched.py) with Python 3.

The kit dates from November 2026, before this release. Its README note that the source is unpublished is out of date. To try the current release, see [Try it offline](#try-it-offline).

```sh
python3 examples/matched.py outcomes.csv
python3 examples/matched.py outcomes.csv --category Agents --size small
```

The script selects long tasks in one category (Tools by default), optionally one model size, matches by task ID and model, and counts `judged_complete`. This reproduces the calculation without rerunning any model. The [judging rules](https://github.com/kingyervannnn/protocolis-replication-kit/blob/35a161571e91a78fcabb46038559e8cecee715d0/JUDGING.md) explain how blocked runs and replacement tasks were handled.

</details>

[Full results](https://protocolis.co/#benchmarks) · [Read the paper](https://protocolis.co/paper/) · [Hosted API](https://protocolis.co/api/)

## Licensing and contact

Protocolis is source-available under [BUSL 1.1](LICENSE). Companies can evaluate it for free. Commercial production use requires a [commercial license](LICENSING.md) while BUSL applies. Each published version converts to AGPL-3.0-only after four years.

**Have a portal you’d like to try?** Tell [Vahagn at Protocolis](mailto:hello@protocolis.co) what your agent needs to do and how you know it worked. Use fictional examples and leave out credentials and customer data. The same address reaches us for integration, licensing and acquisition inquiries.

[Report an issue](CONTRIBUTING.md) · [Security](SECURITY.md) · [Third-party notices](NOTICES.md)
