# Optional harness / lane exports

The director applies these outside the engine, using the actual selected model and
its native effort token, with a unique stable consumer id for each lane:

```sh
export APC_AGENT_MODEL='gpt-6-astra'
export APC_AGENT_EFFORT='high'
export APC_CONSUMER_ID='lane-unique-id'
```

Do not reuse one consumer id for independent agents. Update model/effort after a
selection change. Codex hook inputs do not carry effort: this explicit launcher
export is its only effort channel. Unknown effort tokens remain null. No hook is
installed by these exports. If APC uses an explicit state root, pass the same
APC_STATE_ROOT (or EXP239_STATE_ROOT) to host and engine; writers use APC's pure
path resolver and never inspect broker/settings files.
