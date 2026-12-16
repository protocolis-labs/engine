# Protocolis distribution notices

The Protocolis license covers the designated engine release. The components below retain their own terms. This index accompanies the package, alongside the license texts in the listed directories. Installations may also fetch separate components. Their terms travel with those components.

## Included source and data

- JSON canonicalization derives from Anders Rundgren’s reference implementation, with stricter input checks and validation limits. See [attribution](src/canonical-json.NOTICE) and [Apache 2.0](tools/release/license-texts/Apache-2.0.txt).
- The generated accessibility and selector modules adapt Playwright sources. See the [Playwright notice](src/vendor/playwright-aria/NOTICE) and [license](src/vendor/playwright-aria/LICENSE). The CSS tokenizer derives from Tab Atkins’s parse-css through Playwright. Its [notice](src/vendor/playwright-aria/NOTICE-cssTokenizer) and [CC0 text](src/vendor/playwright-aria/LICENSE-cssTokenizer) are separate.
- The recipe case-folding table derives from Unicode data. See the [Unicode license](tools/release/license-texts/Unicode-3.0.txt).
- The unmodified DuckDuckGo autoconsent files remain under [MPL 2.0](src/vendor/autoconsent/LICENSE). See [file provenance](src/vendor/autoconsent/NOTICE). Obtain the corresponding source without charge from [DuckDuckGo’s autoconsent repository](https://github.com/duckduckgo/autoconsent/tree/7aa056fac72a608da4806880a5cdfe3950549d74) for version 18.5.0. If you need help obtaining that version, contact hello@protocolis.co.

## Bundled libraries and assets

- The viewer derives from KeeWebX and KeeWeb. The [viewer notice](apps/protocolis-ui/dist/NOTICE.md), [core license](apps/protocolis-ui/dist/LICENSE-core.txt), [database license](apps/protocolis-ui/dist/LICENSE-db.txt), [component notices](apps/protocolis-ui/dist/THIRD_PARTY_NOTICES.md) and [JavaScript notices](apps/protocolis-ui/dist/js/app.js.LICENSE.txt) accompany the viewer.
- The npm package includes the MIT license texts for [modified kdbxweb 2.1.1](node_modules/kdbxweb/LICENSE), [@xmldom/xmldom 0.7.13](node_modules/@xmldom/xmldom/LICENSE) and [fflate 0.7.5](node_modules/fflate/LICENSE). These paths are relative to the installed package.
- The native builds use regress 0.12.0 and memchr 2.8.3. Their MIT texts are included for [regress](rust/vendor/regress/LICENSE-MIT) and [memchr](rust/vendor/memchr/LICENSE-MIT).
- The navigation ranker, its model and tokenizer are documented in the [ranker inventory](vendor/navrank36/README.md). See [Model2Vec](vendor/navrank36/licenses/model2vec-MIT.txt), [tokenizer](vendor/navrank36/licenses/tokenizers-Apache-2.0.txt) and [Apache 2.0](vendor/navrank36/licenses/Apache-2.0.txt).
