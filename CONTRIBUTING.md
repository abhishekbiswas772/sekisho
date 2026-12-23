# Contributing

You need Rust 1.100 or later on Linux or macOS. CI builds with the latest stable release. The [code of conduct](CODE_OF_CONDUCT.md) applies.

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --exclude sekisho-py
cargo run --release -- eval
```

- Add a failing test or a benchmark case first, then the fix.
- A new detection rule needs a harmless look-alike in the benchmark, so that false alarms show.
- Do not read a `*_holdout` or `*_blind2` file, or tune a rule on one. They measure what the rules were not written for.
- Scanners never execute, import or fetch what they read. The guard may only make a decision stricter.
- Never commit a real secret. Write made-up ones with an escape, for example `"AK\u0049A..."`, so secret scanners ignore them.

## Release

Update `version` in `Cargo.toml` and add a section to `CHANGELOG.md`, then push a tag such as `v0.2.1`. CI builds, tests and publishes it.
