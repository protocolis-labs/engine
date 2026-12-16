# Third-party notices — Protocolis Desktop

Inventory of the all-target Rust dependency graph in `src-tauri/Cargo.lock`.
All resolved runtime, build and target-specific crate/version pairs are listed. The first-party root is excluded.
An OR expression permits a choice; the elected column records the terms used for this application.
Legacy slash-separated alternatives are treated as OR. AND requirements are retained together.
An unrecognized expression or a crate with only GPL/LGPL/AGPL-family terms fails the gate.

**444 third-party crate/version pairs; 0 blocked.**

## r-efi license elections

| Crate | Version | Declared expression | Elected terms |
| --- | --- | --- | --- |
| r-efi | 5.3.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | MIT |
| r-efi | 6.0.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | MIT |

Both r-efi versions are elected under **MIT**, not their LGPL alternative.
Their getrandom edges are gated by `cfg(all(target_os = "uefi", getrandom_backend = "efi_rng"))`.
They compile only for the applicable UEFI target/backend, not this app's macOS, Windows or Linux builds.

## Unmodified MPL-2.0 components

These crates are used without source modifications. Their MPL notices are retained in
`THIRD_PARTY_LICENSES.txt`; exact source archives are linked below. MPL applies to those
upstream files. No upstream crate sources were changed for this desktop app.

- [cssparser 0.37.0 source](https://crates.io/api/v1/crates/cssparser/0.37.0/download) — MPL-2.0, unmodified.
- [cssparser-macros 0.7.1 source](https://crates.io/api/v1/crates/cssparser-macros/0.7.1/download) — MPL-2.0, unmodified.
- [dtoa-short 0.3.5 source](https://crates.io/api/v1/crates/dtoa-short/0.3.5/download) — MPL-2.0, unmodified.
- [option-ext 0.2.0 source](https://crates.io/api/v1/crates/option-ext/0.2.0/download) — MPL-2.0, unmodified.
- [selectors 0.38.0 source](https://crates.io/api/v1/crates/selectors/0.38.0/download) — MPL-2.0, unmodified.

## Complete inventory and elections

| Crate | Version | Declared license | Elected terms |
| --- | --- | --- | --- |
| adler2 | 2.0.1 | 0BSD OR MIT OR Apache-2.0 | MIT |
| aho-corasick | 1.1.5 | Unlicense OR MIT | MIT |
| alloc-no-stdlib | 3.0.0 | BSD-3-Clause | BSD-3-Clause |
| alloc-stdlib | 0.3.0 | BSD-3-Clause | BSD-3-Clause |
| android_system_properties | 0.1.6 | MIT OR Apache-2.0 | MIT |
| anyhow | 1.0.104 | MIT OR Apache-2.0 | MIT |
| async-broadcast | 0.7.2 | MIT OR Apache-2.0 | MIT |
| async-channel | 2.5.0 | Apache-2.0 OR MIT | MIT |
| async-executor | 1.14.0 | Apache-2.0 OR MIT | MIT |
| async-io | 2.6.0 | Apache-2.0 OR MIT | MIT |
| async-lock | 3.4.2 | Apache-2.0 OR MIT | MIT |
| async-process | 2.5.0 | Apache-2.0 OR MIT | MIT |
| async-recursion | 1.2.0 | MIT OR Apache-2.0 | MIT |
| async-signal | 0.2.14 | Apache-2.0 OR MIT | MIT |
| async-task | 4.7.1 | Apache-2.0 OR MIT | MIT |
| async-trait | 0.1.92 | MIT OR Apache-2.0 | MIT |
| atk | 0.18.2 | MIT | MIT |
| atk-sys | 0.18.2 | MIT | MIT |
| atomic-waker | 1.1.2 | Apache-2.0 OR MIT | MIT |
| autocfg | 1.5.1 | Apache-2.0 OR MIT | MIT |
| base64 | 0.21.7 | MIT OR Apache-2.0 | MIT |
| base64 | 0.23.1 | MIT OR Apache-2.0 | MIT |
| bit-set | 0.8.0 | Apache-2.0 OR MIT | MIT |
| bit-vec | 0.8.0 | Apache-2.0 OR MIT | MIT |
| bitflags | 1.3.2 | MIT/Apache-2.0 | MIT |
| bitflags | 2.13.2 | MIT OR Apache-2.0 | MIT |
| block-buffer | 0.10.4 | MIT OR Apache-2.0 | MIT |
| block2 | 0.6.2 | MIT | MIT |
| blocking | 1.7.0 | Apache-2.0 OR MIT | MIT |
| brotli | 9.1.0 | BSD-3-Clause AND MIT | BSD-3-Clause AND MIT |
| brotli-decompressor | 6.2.0 | BSD-3-Clause/MIT | MIT |
| bs58 | 0.5.1 | MIT/Apache-2.0 | MIT |
| bumpalo | 3.20.3 | MIT OR Apache-2.0 | MIT |
| bytemuck | 1.25.2 | Zlib OR Apache-2.0 OR MIT | MIT |
| byteorder | 1.5.0 | Unlicense OR MIT | MIT |
| bytes | 1.12.1 | MIT | MIT |
| cairo-rs | 0.18.5 | MIT | MIT |
| cairo-sys-rs | 0.18.2 | MIT | MIT |
| camino | 1.2.6 | MIT OR Apache-2.0 | MIT |
| cargo-platform | 0.1.9 | MIT OR Apache-2.0 | MIT |
| cargo_metadata | 0.19.2 | MIT | MIT |
| cargo_toml | 1.0.1 | Apache-2.0 OR MIT | MIT |
| cc | 1.10.0 | MIT OR Apache-2.0 | MIT |
| cesu8 | 1.1.0 | Apache-2.0/MIT | MIT |
| cfb | 0.14.0 | MIT | MIT |
| cfg-expr | 0.15.8 | MIT OR Apache-2.0 | MIT |
| cfg-if | 1.0.5 | MIT OR Apache-2.0 | MIT |
| chrono | 0.4.45 | MIT OR Apache-2.0 | MIT |
| combine | 4.6.9 | MIT | MIT |
| concurrent-queue | 2.5.0 | Apache-2.0 OR MIT | MIT |
| cookie | 0.18.2 | MIT OR Apache-2.0 | MIT |
| core-foundation | 0.10.1 | MIT OR Apache-2.0 | MIT |
| core-foundation-sys | 0.8.7 | MIT OR Apache-2.0 | MIT |
| core-graphics | 0.25.0 | MIT OR Apache-2.0 | MIT |
| core-graphics-types | 0.2.0 | MIT OR Apache-2.0 | MIT |
| cpufeatures | 0.2.17 | MIT OR Apache-2.0 | MIT |
| crc32fast | 1.5.3 | MIT OR Apache-2.0 | MIT |
| crossbeam-channel | 0.5.17 | MIT OR Apache-2.0 | MIT |
| crossbeam-utils | 0.8.23 | MIT OR Apache-2.0 | MIT |
| crypto-common | 0.1.7 | MIT OR Apache-2.0 | MIT |
| cssparser | 0.37.0 | MPL-2.0 | MPL-2.0 |
| cssparser-macros | 0.7.1 | MPL-2.0 | MPL-2.0 |
| ctor | 1.0.13 | Apache-2.0 OR MIT | MIT |
| darling | 0.24.1 | MIT | MIT |
| darling_core | 0.24.1 | MIT | MIT |
| darling_macro | 0.24.1 | MIT | MIT |
| dbus | 0.9.12 | Apache-2.0/MIT | MIT |
| defmt | 1.2.0 | MIT OR Apache-2.0 | MIT |
| defmt-macros | 1.2.0 | MIT OR Apache-2.0 | MIT |
| defmt-parser | 1.1.0 | MIT OR Apache-2.0 | MIT |
| deranged | 0.5.9 | MIT OR Apache-2.0 | MIT |
| derive_more | 2.1.1 | MIT | MIT |
| derive_more-impl | 2.1.1 | MIT | MIT |
| digest | 0.10.7 | MIT OR Apache-2.0 | MIT |
| dirs | 6.0.0 | MIT OR Apache-2.0 | MIT |
| dirs | 7.0.0 | MIT OR Apache-2.0 | MIT |
| dirs-sys | 0.5.0 | MIT OR Apache-2.0 | MIT |
| dispatch2 | 0.3.1 | Zlib OR Apache-2.0 OR MIT | MIT |
| displaydoc | 0.2.7 | MIT OR Apache-2.0 | MIT |
| dlopen2 | 0.8.2 | MIT | MIT |
| dlopen2_derive | 0.4.3 | MIT | MIT |
| dom_query | 0.28.0 | MIT | MIT |
| dpi | 0.1.2 | Apache-2.0 AND MIT | Apache-2.0 AND MIT |
| dtoa | 1.0.11 | MIT OR Apache-2.0 | MIT |
| dtoa-short | 0.3.5 | MPL-2.0 | MPL-2.0 |
| dunce | 1.0.5 | CC0-1.0 OR MIT-0 OR Apache-2.0 | Apache-2.0 |
| dyn-clone | 1.0.20 | MIT OR Apache-2.0 | MIT |
| embed-resource | 3.0.12 | MIT | MIT |
| embed_plist | 1.2.2 | MIT OR Apache-2.0 | MIT |
| endi | 1.1.1 | MIT | MIT |
| enumflags2 | 0.7.12 | MIT OR Apache-2.0 | MIT |
| enumflags2_derive | 0.7.12 | MIT OR Apache-2.0 | MIT |
| equivalent | 1.0.3 | Apache-2.0 OR MIT | MIT |
| erased-serde | 0.4.11 | MIT OR Apache-2.0 | MIT |
| errno | 0.3.14 | MIT OR Apache-2.0 | MIT |
| event-listener | 5.4.2 | Apache-2.0 OR MIT | MIT |
| event-listener-strategy | 0.5.4 | Apache-2.0 OR MIT | MIT |
| fastrand | 2.5.0 | Apache-2.0 OR MIT | MIT |
| fdeflate | 0.3.7 | MIT OR Apache-2.0 | MIT |
| field-offset | 0.3.6 | MIT OR Apache-2.0 | MIT |
| find-msvc-tools | 0.1.15 | MIT OR Apache-2.0 | MIT |
| flate2 | 1.1.10 | MIT OR Apache-2.0 | MIT |
| fnv | 1.0.7 | Apache-2.0 / MIT | MIT |
| foldhash | 0.2.0 | Zlib | Zlib |
| foreign-types | 0.5.0 | MIT/Apache-2.0 | MIT |
| foreign-types-macros | 0.2.4 | MIT/Apache-2.0 | MIT |
| foreign-types-shared | 0.3.1 | MIT/Apache-2.0 | MIT |
| form_urlencoded | 1.2.2 | MIT OR Apache-2.0 | MIT |
| futures-channel | 0.3.34 | MIT OR Apache-2.0 | MIT |
| futures-core | 0.3.34 | MIT OR Apache-2.0 | MIT |
| futures-executor | 0.3.34 | MIT OR Apache-2.0 | MIT |
| futures-io | 0.3.34 | MIT OR Apache-2.0 | MIT |
| futures-lite | 2.6.1 | Apache-2.0 OR MIT | MIT |
| futures-macro | 0.3.34 | MIT OR Apache-2.0 | MIT |
| futures-sink | 0.3.34 | MIT OR Apache-2.0 | MIT |
| futures-task | 0.3.34 | MIT OR Apache-2.0 | MIT |
| futures-util | 0.3.34 | MIT OR Apache-2.0 | MIT |
| gdk | 0.18.2 | MIT | MIT |
| gdk-pixbuf | 0.18.5 | MIT | MIT |
| gdk-pixbuf-sys | 0.18.0 | MIT | MIT |
| gdk-sys | 0.18.2 | MIT | MIT |
| gdkwayland-sys | 0.18.2 | MIT | MIT |
| gdkx11 | 0.18.2 | MIT | MIT |
| gdkx11-sys | 0.18.2 | MIT | MIT |
| generic-array | 0.14.7 | MIT | MIT |
| getrandom | 0.3.4 | MIT OR Apache-2.0 | MIT |
| getrandom | 0.4.3 | MIT OR Apache-2.0 | MIT |
| gio | 0.18.4 | MIT | MIT |
| gio-sys | 0.18.1 | MIT | MIT |
| glib | 0.18.5 | MIT | MIT |
| glib-macros | 0.18.5 | MIT | MIT |
| glib-sys | 0.18.1 | MIT | MIT |
| glob | 0.3.4 | MIT OR Apache-2.0 | MIT |
| gobject-sys | 0.18.0 | MIT | MIT |
| gtk | 0.18.2 | MIT | MIT |
| gtk-sys | 0.18.2 | MIT | MIT |
| gtk3-macros | 0.18.2 | MIT | MIT |
| hashbrown | 0.12.3 | MIT OR Apache-2.0 | MIT |
| hashbrown | 0.17.1 | MIT OR Apache-2.0 | MIT |
| heck | 0.4.1 | MIT OR Apache-2.0 | MIT |
| heck | 0.5.0 | MIT OR Apache-2.0 | MIT |
| hermit-abi | 0.5.3 | MIT OR Apache-2.0 | MIT |
| hex | 0.4.3 | MIT OR Apache-2.0 | MIT |
| html5ever | 0.39.0 | MIT OR Apache-2.0 | MIT |
| http | 1.5.0 | MIT OR Apache-2.0 | MIT |
| http-body | 1.1.0 | MIT | MIT |
| http-body-util | 0.1.5 | MIT | MIT |
| httparse | 1.10.1 | MIT OR Apache-2.0 | MIT |
| hyper | 1.12.0 | MIT | MIT |
| hyper-util | 0.1.21 | MIT | MIT |
| iana-time-zone | 0.1.65 | MIT OR Apache-2.0 | MIT |
| iana-time-zone-haiku | 0.1.2 | MIT OR Apache-2.0 | MIT |
| ico | 0.6.0 | MIT | MIT |
| icu_collections | 2.4.0 | Unicode-3.0 | Unicode-3.0 |
| icu_locale_core | 2.4.0 | Unicode-3.0 | Unicode-3.0 |
| icu_normalizer | 2.4.0 | Unicode-3.0 | Unicode-3.0 |
| icu_normalizer_data | 2.4.0 | Unicode-3.0 | Unicode-3.0 |
| icu_properties | 2.4.0 | Unicode-3.0 | Unicode-3.0 |
| icu_properties_data | 2.4.0 | Unicode-3.0 | Unicode-3.0 |
| icu_provider | 2.4.0 | Unicode-3.0 | Unicode-3.0 |
| ident_case | 1.0.1 | MIT/Apache-2.0 | MIT |
| idna | 1.1.0 | MIT OR Apache-2.0 | MIT |
| idna_adapter | 1.2.2 | Apache-2.0 OR MIT | MIT |
| indexmap | 1.9.3 | Apache-2.0 OR MIT | MIT |
| indexmap | 2.14.2 | Apache-2.0 OR MIT | MIT |
| infer | 0.22.0 | MIT | MIT |
| ipnet | 2.12.2 | MIT OR Apache-2.0 | MIT |
| itoa | 1.0.18 | MIT OR Apache-2.0 | MIT |
| javascriptcore-rs | 1.1.2 | MIT | MIT |
| javascriptcore-rs-sys | 1.1.1 | MIT | MIT |
| jiff | 0.2.38 | Unlicense OR MIT | MIT |
| jiff-core | 0.1.1 | Unlicense OR MIT | MIT |
| jiff-static | 0.2.38 | Unlicense OR MIT | MIT |
| jiff-tzdb | 0.1.9 | Unlicense OR MIT | MIT |
| jiff-tzdb-platform | 0.1.3 | Unlicense OR MIT | MIT |
| jni | 0.21.1 | MIT/Apache-2.0 | MIT |
| jni-sys | 0.3.1 | MIT OR Apache-2.0 | MIT |
| jni-sys | 0.4.1 | MIT OR Apache-2.0 | MIT |
| jni-sys-macros | 0.4.1 | MIT OR Apache-2.0 | MIT |
| js-sys | 0.3.106 | MIT OR Apache-2.0 | MIT |
| json-patch | 4.2.0 | MIT/Apache-2.0 | MIT |
| jsonptr | 0.7.1 | MIT OR Apache-2.0 | MIT |
| keyboard-types | 0.8.3 | MIT OR Apache-2.0 | MIT |
| libappindicator | 0.9.0 | Apache-2.0 OR MIT | MIT |
| libappindicator-sys | 0.9.0 | Apache-2.0 OR MIT | MIT |
| libc | 0.2.191 | MIT OR Apache-2.0 | MIT |
| libdbus-sys | 0.2.7 | Apache-2.0/MIT | MIT |
| libloading | 0.7.4 | ISC | ISC |
| libredox | 0.1.25 | MIT | MIT |
| linux-raw-sys | 0.12.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | MIT |
| litemap | 0.8.3 | Unicode-3.0 | Unicode-3.0 |
| lock_api | 0.4.14 | MIT OR Apache-2.0 | MIT |
| log | 0.4.34 | MIT OR Apache-2.0 | MIT |
| markup5ever | 0.39.0 | MIT OR Apache-2.0 | MIT |
| memchr | 2.8.3 | Unlicense OR MIT | MIT |
| memoffset | 0.9.1 | MIT | MIT |
| mime | 0.3.17 | MIT OR Apache-2.0 | MIT |
| miniz_oxide | 0.8.9 | MIT OR Zlib OR Apache-2.0 | MIT |
| miniz_oxide | 0.9.1 | MIT OR Zlib OR Apache-2.0 | MIT |
| mio | 1.2.4 | MIT | MIT |
| muda | 0.20.0 | Apache-2.0 OR MIT | MIT |
| ndk | 0.9.0 | MIT OR Apache-2.0 | MIT |
| ndk-context | 0.1.1 | MIT OR Apache-2.0 | MIT |
| ndk-sys | 0.6.0+11769913 | MIT OR Apache-2.0 | MIT |
| new_debug_unreachable | 1.0.6 | MIT | MIT |
| num-conv | 0.2.2 | MIT OR Apache-2.0 | MIT |
| num-traits | 0.2.19 | MIT OR Apache-2.0 | MIT |
| num_enum | 0.7.6 | BSD-3-Clause OR MIT OR Apache-2.0 | MIT |
| num_enum_derive | 0.7.6 | BSD-3-Clause OR MIT OR Apache-2.0 | MIT |
| objc2 | 0.6.5 | MIT | MIT |
| objc2-app-kit | 0.3.2 | Zlib OR Apache-2.0 OR MIT | MIT |
| objc2-cloud-kit | 0.3.2 | Zlib OR Apache-2.0 OR MIT | MIT |
| objc2-core-data | 0.3.2 | Zlib OR Apache-2.0 OR MIT | MIT |
| objc2-core-foundation | 0.3.2 | Zlib OR Apache-2.0 OR MIT | MIT |
| objc2-core-graphics | 0.3.2 | Zlib OR Apache-2.0 OR MIT | MIT |
| objc2-core-image | 0.3.2 | Zlib OR Apache-2.0 OR MIT | MIT |
| objc2-core-location | 0.3.2 | Zlib OR Apache-2.0 OR MIT | MIT |
| objc2-core-text | 0.3.2 | Zlib OR Apache-2.0 OR MIT | MIT |
| objc2-encode | 4.1.0 | MIT | MIT |
| objc2-exception-helper | 0.1.1 | Zlib OR Apache-2.0 OR MIT | MIT |
| objc2-foundation | 0.3.2 | MIT | MIT |
| objc2-io-surface | 0.3.2 | Zlib OR Apache-2.0 OR MIT | MIT |
| objc2-quartz-core | 0.3.2 | Zlib OR Apache-2.0 OR MIT | MIT |
| objc2-ui-kit | 0.3.2 | Zlib OR Apache-2.0 OR MIT | MIT |
| objc2-user-notifications | 0.3.2 | Zlib OR Apache-2.0 OR MIT | MIT |
| objc2-web-kit | 0.3.2 | Zlib OR Apache-2.0 OR MIT | MIT |
| once_cell | 1.21.4 | MIT OR Apache-2.0 | MIT |
| option-ext | 0.2.0 | MPL-2.0 | MPL-2.0 |
| ordered-stream | 0.2.0 | MIT OR Apache-2.0 | MIT |
| pango | 0.18.3 | MIT | MIT |
| pango-sys | 0.18.0 | MIT | MIT |
| parking | 2.2.1 | Apache-2.0 OR MIT | MIT |
| parking_lot | 0.12.5 | MIT OR Apache-2.0 | MIT |
| parking_lot_core | 0.9.12 | MIT OR Apache-2.0 | MIT |
| percent-encoding | 2.3.2 | MIT OR Apache-2.0 | MIT |
| phf | 0.13.1 | MIT | MIT |
| phf_codegen | 0.13.1 | MIT | MIT |
| phf_generator | 0.13.1 | MIT | MIT |
| phf_macros | 0.13.1 | MIT | MIT |
| phf_shared | 0.13.1 | MIT | MIT |
| pin-project-lite | 0.2.17 | Apache-2.0 OR MIT | MIT |
| piper | 0.2.5 | MIT OR Apache-2.0 | MIT |
| pkg-config | 0.3.34 | MIT OR Apache-2.0 | MIT |
| plist | 1.10.3 | MIT | MIT |
| png | 0.18.1 | MIT OR Apache-2.0 | MIT |
| polling | 3.11.0 | Apache-2.0 OR MIT | MIT |
| portable-atomic | 1.15.0 | Apache-2.0 OR MIT | MIT |
| portable-atomic-util | 0.2.8 | Apache-2.0 OR MIT | MIT |
| potential_utf | 0.1.6 | Unicode-3.0 | Unicode-3.0 |
| powerfmt | 0.2.1 | MIT OR Apache-2.0 | MIT |
| precomputed-hash | 0.1.1 | MIT | MIT |
| proc-macro-crate | 1.3.1 | MIT OR Apache-2.0 | MIT |
| proc-macro-crate | 2.0.2 | MIT OR Apache-2.0 | MIT |
| proc-macro-crate | 3.5.0 | MIT OR Apache-2.0 | MIT |
| proc-macro-error | 1.0.4 | MIT OR Apache-2.0 | MIT |
| proc-macro-error-attr | 1.0.4 | MIT OR Apache-2.0 | MIT |
| proc-macro2 | 1.0.107 | MIT OR Apache-2.0 | MIT |
| quick-xml | 0.42.0 | MIT | MIT |
| quote | 1.0.47 | MIT OR Apache-2.0 | MIT |
| r-efi | 5.3.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | MIT |
| r-efi | 6.0.0 | MIT OR Apache-2.0 OR LGPL-2.1-or-later | MIT |
| raw-window-handle | 0.6.2 | MIT OR Apache-2.0 OR Zlib | MIT |
| redox_syscall | 0.5.18 | MIT | MIT |
| redox_users | 0.5.3 | MIT | MIT |
| ref-cast | 1.0.27 | MIT OR Apache-2.0 | MIT |
| ref-cast-impl | 1.0.27 | MIT OR Apache-2.0 | MIT |
| regex | 1.13.1 | MIT OR Apache-2.0 | MIT |
| regex-automata | 0.4.18 | MIT OR Apache-2.0 | MIT |
| regex-syntax | 0.8.11 | MIT OR Apache-2.0 | MIT |
| reqwest | 0.13.5 | MIT OR Apache-2.0 | MIT |
| rustc-hash | 2.1.3 | Apache-2.0 OR MIT | MIT |
| rustc_version | 0.4.1 | MIT OR Apache-2.0 | MIT |
| rustix | 1.1.5 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | MIT |
| rustversion | 1.0.23 | MIT OR Apache-2.0 | MIT |
| same-file | 1.0.6 | Unlicense/MIT | MIT |
| schemars | 0.8.22 | MIT | MIT |
| schemars | 0.9.0 | MIT | MIT |
| schemars | 1.2.3 | MIT | MIT |
| schemars_derive | 0.8.22 | MIT | MIT |
| scopeguard | 1.2.0 | MIT OR Apache-2.0 | MIT |
| selectors | 0.38.0 | MPL-2.0 | MPL-2.0 |
| semver | 1.0.28 | MIT OR Apache-2.0 | MIT |
| serde | 1.0.229 | MIT OR Apache-2.0 | MIT |
| serde-untagged | 0.1.9 | MIT OR Apache-2.0 | MIT |
| serde_core | 1.0.229 | MIT OR Apache-2.0 | MIT |
| serde_derive | 1.0.229 | MIT OR Apache-2.0 | MIT |
| serde_derive_internals | 0.29.1 | MIT OR Apache-2.0 | MIT |
| serde_json | 1.0.154 | MIT OR Apache-2.0 | MIT |
| serde_repr | 0.1.21 | MIT OR Apache-2.0 | MIT |
| serde_spanned | 0.6.9 | MIT OR Apache-2.0 | MIT |
| serde_spanned | 1.1.2 | MIT OR Apache-2.0 | MIT |
| serde_with | 3.24.0 | MIT OR Apache-2.0 | MIT |
| serde_with_macros | 3.24.0 | MIT OR Apache-2.0 | MIT |
| serialize-to-javascript | 0.1.2 | MIT OR Apache-2.0 | MIT |
| serialize-to-javascript-impl | 0.1.2 | MIT OR Apache-2.0 | MIT |
| servo_arc | 0.4.3 | MIT OR Apache-2.0 | MIT |
| sha2 | 0.10.9 | MIT OR Apache-2.0 | MIT |
| shlex | 2.0.1 | MIT OR Apache-2.0 | MIT |
| signal-hook-registry | 1.4.8 | MIT OR Apache-2.0 | MIT |
| simd-adler32 | 0.3.10 | MIT | MIT |
| siphasher | 1.0.4 | MIT OR Apache-2.0 | MIT |
| slab | 0.4.12 | MIT | MIT |
| smallvec | 1.16.4 | MIT OR Apache-2.0 | MIT |
| socket2 | 0.6.5 | MIT OR Apache-2.0 | MIT |
| softbuffer | 0.4.8 | MIT OR Apache-2.0 | MIT |
| soup3 | 0.5.0 | MIT | MIT |
| soup3-sys | 0.5.0 | MIT | MIT |
| stable_deref_trait | 1.2.1 | MIT OR Apache-2.0 | MIT |
| static_vcruntime | 3.0.0 | MIT OR Apache-2.0 OR Zlib | MIT |
| string_cache | 0.9.0 | MIT OR Apache-2.0 | MIT |
| string_cache_codegen | 0.6.1 | MIT OR Apache-2.0 | MIT |
| strsim | 0.11.1 | MIT | MIT |
| swift-rs | 1.0.9 | MIT OR Apache-2.0 | MIT |
| syn | 1.0.109 | MIT OR Apache-2.0 | MIT |
| syn | 2.0.119 | MIT OR Apache-2.0 | MIT |
| syn | 3.0.9 | MIT OR Apache-2.0 | MIT |
| sync_wrapper | 1.0.2 | Apache-2.0 | Apache-2.0 |
| synstructure | 0.14.0 | MIT | MIT |
| system-deps | 6.2.2 | MIT OR Apache-2.0 | MIT |
| tao | 0.37.2 | Apache-2.0 | Apache-2.0 |
| tao-macros | 0.1.4 | MIT OR Apache-2.0 | MIT |
| target-lexicon | 0.12.16 | Apache-2.0 WITH LLVM-exception | Apache-2.0 WITH LLVM-exception |
| tauri | 2.12.5 | Apache-2.0 OR MIT | MIT |
| tauri-build | 2.7.4 | Apache-2.0 OR MIT | MIT |
| tauri-codegen | 2.7.4 | Apache-2.0 OR MIT | MIT |
| tauri-macros | 2.7.4 | Apache-2.0 OR MIT | MIT |
| tauri-plugin-single-instance | 2.5.4 | Apache-2.0 OR MIT | MIT |
| tauri-runtime | 2.12.2 | Apache-2.0 OR MIT | MIT |
| tauri-runtime-wry | 2.12.3 | Apache-2.0 OR MIT | MIT |
| tauri-utils | 2.10.2 | Apache-2.0 OR MIT | MIT |
| tauri-winres | 0.3.7 | MIT | MIT |
| tempfile | 3.27.0 | MIT OR Apache-2.0 | MIT |
| tendril | 0.5.1 | MIT OR Apache-2.0 | MIT |
| thiserror | 1.0.69 | MIT OR Apache-2.0 | MIT |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | MIT |
| thiserror-impl | 1.0.69 | MIT OR Apache-2.0 | MIT |
| thiserror-impl | 2.0.21 | MIT OR Apache-2.0 | MIT |
| time | 0.3.55 | MIT OR Apache-2.0 | MIT |
| time-core | 0.1.9 | MIT OR Apache-2.0 | MIT |
| time-macros | 0.2.32 | MIT OR Apache-2.0 | MIT |
| tinystr | 0.8.5 | Unicode-3.0 | Unicode-3.0 |
| tinyvec | 1.13.3 | Zlib OR Apache-2.0 OR MIT | MIT |
| tokio | 1.54.1 | MIT | MIT |
| tokio-util | 0.7.20 | MIT | MIT |
| toml | 0.8.2 | MIT OR Apache-2.0 | MIT |
| toml | 1.1.8+spec-1.1.0 | MIT OR Apache-2.0 | MIT |
| toml_datetime | 0.6.3 | MIT OR Apache-2.0 | MIT |
| toml_datetime | 1.1.2+spec-1.1.0 | MIT OR Apache-2.0 | MIT |
| toml_edit | 0.19.15 | MIT OR Apache-2.0 | MIT |
| toml_edit | 0.20.2 | MIT OR Apache-2.0 | MIT |
| toml_edit | 0.25.17+spec-1.1.0 | MIT OR Apache-2.0 | MIT |
| toml_parser | 1.1.5+spec-1.1.0 | MIT OR Apache-2.0 | MIT |
| toml_writer | 1.1.3+spec-1.1.0 | MIT OR Apache-2.0 | MIT |
| tower | 0.5.3 | MIT | MIT |
| tower-http | 0.6.11 | MIT | MIT |
| tower-layer | 0.3.3 | MIT | MIT |
| tower-service | 0.3.3 | MIT | MIT |
| tracing | 0.1.44 | MIT | MIT |
| tracing-attributes | 0.1.31 | MIT | MIT |
| tracing-core | 0.1.36 | MIT | MIT |
| tray-icon | 0.25.1 | MIT OR Apache-2.0 | MIT |
| try-lock | 0.2.5 | MIT | MIT |
| typeid | 1.0.3 | MIT OR Apache-2.0 | MIT |
| typenum | 1.20.1 | MIT OR Apache-2.0 | MIT |
| uds_windows | 1.2.1 | MIT | MIT |
| unicode-ident | 1.0.27 | (MIT OR Apache-2.0) AND Unicode-3.0 | MIT AND Unicode-3.0 |
| unicode-segmentation | 1.13.3 | MIT OR Apache-2.0 | MIT |
| url | 2.5.8 | MIT OR Apache-2.0 | MIT |
| urlpattern | 0.6.0 | MIT | MIT |
| utf8_iter | 1.0.4 | Apache-2.0 OR MIT | MIT |
| uuid | 1.29.0 | Apache-2.0 OR MIT | MIT |
| version-compare | 0.2.1 | MIT | MIT |
| version_check | 0.9.5 | MIT/Apache-2.0 | MIT |
| vswhom | 0.1.0 | MIT | MIT |
| vswhom-sys | 0.1.3 | MIT | MIT |
| walkdir | 2.5.0 | Unlicense/MIT | MIT |
| want | 0.3.2 | MIT | MIT |
| wasi | 0.11.1+wasi-snapshot-preview1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | MIT |
| wasip2 | 1.0.4+wasi-0.2.12 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | MIT |
| wasm-bindgen | 0.2.129 | MIT OR Apache-2.0 | MIT |
| wasm-bindgen-futures | 0.4.79 | MIT OR Apache-2.0 | MIT |
| wasm-bindgen-macro | 0.2.129 | MIT OR Apache-2.0 | MIT |
| wasm-bindgen-macro-support | 0.2.129 | MIT OR Apache-2.0 | MIT |
| wasm-bindgen-shared | 0.2.129 | MIT OR Apache-2.0 | MIT |
| wasm-streams | 0.5.0 | MIT OR Apache-2.0 | MIT |
| web-sys | 0.3.106 | MIT OR Apache-2.0 | MIT |
| web-time | 1.1.0 | MIT OR Apache-2.0 | MIT |
| web_atoms | 0.2.6 | MIT OR Apache-2.0 | MIT |
| webkit2gtk | 2.0.2 | MIT | MIT |
| webkit2gtk-sys | 2.0.2 | MIT | MIT |
| webview2-com | 0.39.1 | MIT | MIT |
| webview2-com-macros | 0.8.1 | MIT | MIT |
| webview2-com-sys | 0.39.1 | MIT | MIT |
| winapi | 0.3.9 | MIT/Apache-2.0 | MIT |
| winapi-i686-pc-windows-gnu | 0.4.0 | MIT/Apache-2.0 | MIT |
| winapi-util | 0.1.11 | Unlicense OR MIT | MIT |
| winapi-x86_64-pc-windows-gnu | 0.4.0 | MIT/Apache-2.0 | MIT |
| window-vibrancy | 0.8.1 | Apache-2.0 OR MIT | MIT |
| windows | 0.62.2 | MIT OR Apache-2.0 | MIT |
| windows-collections | 0.3.2 | MIT OR Apache-2.0 | MIT |
| windows-core | 0.62.2 | MIT OR Apache-2.0 | MIT |
| windows-future | 0.3.2 | MIT OR Apache-2.0 | MIT |
| windows-implement | 0.60.2 | MIT OR Apache-2.0 | MIT |
| windows-interface | 0.59.3 | MIT OR Apache-2.0 | MIT |
| windows-link | 0.2.1 | MIT OR Apache-2.0 | MIT |
| windows-numerics | 0.3.1 | MIT OR Apache-2.0 | MIT |
| windows-result | 0.4.1 | MIT OR Apache-2.0 | MIT |
| windows-strings | 0.5.1 | MIT OR Apache-2.0 | MIT |
| windows-sys | 0.45.0 | MIT OR Apache-2.0 | MIT |
| windows-sys | 0.61.2 | MIT OR Apache-2.0 | MIT |
| windows-targets | 0.42.2 | MIT OR Apache-2.0 | MIT |
| windows-threading | 0.2.1 | MIT OR Apache-2.0 | MIT |
| windows-version | 0.1.7 | MIT OR Apache-2.0 | MIT |
| windows_aarch64_gnullvm | 0.42.2 | MIT OR Apache-2.0 | MIT |
| windows_aarch64_msvc | 0.42.2 | MIT OR Apache-2.0 | MIT |
| windows_i686_gnu | 0.42.2 | MIT OR Apache-2.0 | MIT |
| windows_i686_msvc | 0.42.2 | MIT OR Apache-2.0 | MIT |
| windows_x86_64_gnu | 0.42.2 | MIT OR Apache-2.0 | MIT |
| windows_x86_64_gnullvm | 0.42.2 | MIT OR Apache-2.0 | MIT |
| windows_x86_64_msvc | 0.42.2 | MIT OR Apache-2.0 | MIT |
| winnow | 0.5.40 | MIT | MIT |
| winnow | 1.0.4 | MIT | MIT |
| winreg | 0.56.0 | MIT | MIT |
| wit-bindgen | 0.57.1 | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | MIT |
| writeable | 0.6.4 | Unicode-3.0 | Unicode-3.0 |
| wry | 0.57.1 | Apache-2.0 OR MIT | MIT |
| x11 | 2.21.0 | MIT | MIT |
| x11-dl | 2.21.0 | MIT | MIT |
| yoke | 0.8.4 | Unicode-3.0 | Unicode-3.0 |
| yoke-derive | 0.8.4 | Unicode-3.0 | Unicode-3.0 |
| zbus | 5.19.0 | MIT | MIT |
| zbus_macros | 5.19.0 | MIT | MIT |
| zbus_names | 4.3.5 | MIT | MIT |
| zcheapstr | 1.1.0 | MIT | MIT |
| zerofrom | 0.1.8 | Unicode-3.0 | Unicode-3.0 |
| zerofrom-derive | 0.1.8 | Unicode-3.0 | Unicode-3.0 |
| zerotrie | 0.2.5 | Unicode-3.0 | Unicode-3.0 |
| zerovec | 0.11.9 | Unicode-3.0 | Unicode-3.0 |
| zerovec-derive | 0.11.7 | Unicode-3.0 | Unicode-3.0 |
| zlib-rs | 0.6.8 | Zlib | Zlib |
| zmij | 1.0.23 | MIT | MIT |
| zvariant | 5.15.1 | MIT | MIT |
| zvariant_derive | 5.15.1 | MIT | MIT |
| zvariant_utils | 4.2.0 | MIT | MIT |

## Platform and development tooling

The Linux packages use system GTK 3, WebKitGTK 4.1 and their shared libraries. They do not bundle a browser runtime.
The macOS package uses WKWebView. The Windows application uses WebView2.
The Tauri CLI is build tooling (Apache-2.0 OR MIT, MIT elected) and is not shipped in the application.
The local engine and the web interface it serves are installed separately; their own license and notices apply.
