# Protocolis

**A just-in-time web compiler for AI agents.** On the first visit to a site, Protocolis turns the live page into operations your agent can call. After each action, it checks what changed. No site-specific scripts or recorded walkthroughs required.

[Install](#use-the-engine) · [Try it offline](#try-it-offline) · [How it works](#how-it-works) · [Benchmarks](#benchmarks) · [Paper](https://protocolis.co/paper/) · [Licensing](LICENSING.md)

[![Two recorded drags from e2. The pawn snaps back after a three-square move to e5 and stays on e4 after a two-square move.](docs/pawn.gif)](https://protocolis.co/media/chess.mp4)

**The browser performed both drags. Only one moved the pawn.** Protocolis can tell which one worked without knowing a single rule of chess.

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

## Where this matters

Your agent submits an invoice on a supplier portal it’s never seen. The page goes blank. **Did the invoice go through? Is it safe to try again?**

Have the agent look for a submitted record with the right invoice ID. If it can’t find one, it can flag the invoice for review before risking a duplicate.

The Broker keeps credentials out of the model’s context. The optional Portal Mapper starts empty and saves site knowledge locally for repeat visits.

## Use the engine

Install the [Protocolis CLI](https://www.npmjs.com/package/@protocolis/engine) with Node.js 24 or later.

```sh
npm install -g @protocolis/engine
apc --version
```

The install also brings the default models: the challenge solver and the document scan set, about 1.3 GB, each checked against its pinned size and SHA-256. npm 11 runs a package's install script only when allowed, so use `npm install -g --allow-scripts=@protocolis/engine @protocolis/engine` to fetch them during the install; otherwise the first `apc` command fetches them in the background. `apc models install` fetches them at any time, `apc models status` reports them, and `APC_SKIP_MODELS=1` skips them. The optional second table reader, Nemotron Parse (about 9.4 GB with its Python environment), is installed only by `apc models install nemotron`, which states its size and asks first.

Once the CLI is installed, run `apc --accept-terms` to review the [license](LICENSE) and [CLI terms](TERMS.md). Choose either interface for the same local vault.

| Command | What opens |
| --- | --- |
| `apc broker` | The Broker in your terminal |
| `apc viewer` | A local web interface at the URL printed by the command |

The browser interface comes with the engine. The desktop app is optional. The failure log is on by default and local only. It records classes and masked sites, with no page or typed text. Run `apc failures off` to disable it.

## Benchmarks

On the same 50 task and model combinations, Protocolis Adaptive completed **40** runs and Browser Use in tools mode completed **19**.

| Browser tool | Completed | Rate |
| --- | ---: | ---: |
| Protocolis Adaptive | 40 / 50 | 80% |
| Protocolis Standard | 39 / 50 | 78% |
| Playwright MCP | 20 / 50 | 40% |
| Browser Use (tools mode) | 19 / 50 | 38% |
| Browser Harness | 14 / 50 | 28% |

We measured earlier builds in November 2026. We included every long task and model combination with a result for all five tools. That covers 20 distinct tasks across three models. WebJudge scored completion. Every Protocolis run started with no memory of the site.

<details>
<summary>Recompute the table from the published results</summary>

The [replication kit](https://github.com/kingyervannnn/protocolis-replication-kit/tree/35a161571e91a78fcabb46038559e8cecee715d0) contains 3,443 recorded outcomes across all task sets. Download [outcomes.csv](https://raw.githubusercontent.com/kingyervannnn/protocolis-replication-kit/35a161571e91a78fcabb46038559e8cecee715d0/outcomes.csv) into the repository root and run the [counting script](examples/matched.py) with Python 3.

The kit dates from November 2026, before this release. Its README note that the source is unpublished is out of date. To try the current release, see [Try it offline](#try-it-offline).

```sh
python3 examples/matched.py outcomes.csv
```

The script selects long tasks in the Tools category, matches by task ID and model, and counts `judged_complete`. This reproduces the calculation without rerunning any model. The [judging rules](https://github.com/kingyervannnn/protocolis-replication-kit/blob/35a161571e91a78fcabb46038559e8cecee715d0/JUDGING.md) explain how blocked runs and replacement tasks were handled.

</details>

[Full results](https://protocolis.co/#benchmarks) · [Read the paper](https://protocolis.co/paper/) · [Hosted API](https://protocolis.co/api/)

## Licensing and contact

Protocolis is source-available under [BUSL 1.1](LICENSE). Companies can evaluate it for free. Commercial production use requires a [commercial license](LICENSING.md) while BUSL applies. Each published version converts to AGPL-3.0-only after four years.

**Have a portal you’d like to try?** Tell [Vahagn at Protocolis](mailto:hello@protocolis.co) what your agent needs to do and how you know it worked. Use fictional examples and leave out credentials and customer data. The same address reaches us for integration, licensing and acquisition inquiries.

[Report an issue](CONTRIBUTING.md) · [Security](SECURITY.md) · [Third-party notices](NOTICES.md)
