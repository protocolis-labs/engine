# Bundled navigation ranker

Production choices are `off` (default) and `model2vec`, with `taskLinks:on`.
One lazy owner-local scorer serves Standard/Adaptive and external/native Agent.
No model service, daemon, client runtime, dependency install or download is needed.

Selected model: `minishlab/potion-base-2M`, pinned revision
`389b9f64be5aa4ae7a6bc6fe95ef20ce485ae5da` (model card declares MIT).
The checked-in Model2Vec MIT license and tokenizer Apache-2.0 license are retained.
`manifest.json` records exact selected files, bytes and SHA-256 hashes.
Model/tokenizer assets are checked on load. Runtime distribution is the unmodified
`@huggingface/tokenizers@0.2.0` `dist/tokenizers.mjs`, SHA-256
`1c4a848f86156201c033d6cd08c4cf81ae1088552acec3367f31ef086edf5af0`.
The reduced lock records that exact package and integrity. The offline packaging
script copies it only from an already-provisioned distribution after checking its hash.

Model2Vec removes unknown tokens, averages token vectors and computes cosine.
At most 32 labels, 256 task/160 label Unicode points and 128 tokens per embedding.
Loading is cached per owner process. Cooperative timeout cannot preempt synchronous
CPU: elapsed/CPU costs are measured and results that exceed the budget are rejected.
Full/count views only permute existing members; compact views keep the eight-link
contract. Advisory snapshot/row hashes do not authorize actions or settle ambiguity.

TinyBERT, cascade and ONNX runtime are excluded from this integration. Their original
source/assets/tests remain in the frozen cfd40c8 experiment, not the installed package.
This candidate has no default-on or established speed/finish qualification claim.
