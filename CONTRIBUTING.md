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
- Sign off each commit with `git commit -s`. That states that you may contribute the code under the Apache-2.0 licence, as in the
  [Developer Certificate of Origin](https://developercertificate.org). There is no other agreement to sign.
- Tests that attack the sandbox run only in CI, on machines that are thrown away. Do not set `SEKISHO_ESCAPE_TESTS` on your own computer.
- Never commit a real secret. Write made-up ones with an escape, for example `"AK\u0049A..."`, so secret scanners ignore them.

## Release

1. Set the version in `Cargo.toml` (twice: the workspace and its crates) and `sdk/typescript/package.json`, and add a section to `CHANGELOG.md`. CI compares them.
2. Merge, then push a tag such as `v0.5.0`. CI builds, tests and publishes the release and the container image.
3. When the macOS files are there too, run `.github/scripts/update-formula.sh VERSION SHA256SUMS` and merge the change.

The other registries need an account, so a person sets them up once. After that a tag publishes there as well, without a stored token:

| Registry | Once, by hand | Then set this repository variable to `true` |
|---|---|---|
| PyPI | Add a pending publisher for project `sekisho`, this repository and `release.yml` | `PUBLISH_PYPI` |
| npm | `cd sdk/typescript && npm publish --access public`, then add `release.yml` as trusted publisher of `sekisho-sdk` | `PUBLISH_NPM` |
| crates.io | `cargo publish --workspace --exclude sekisho-py`, then add `release.yml` as trusted publisher of each of the six crates | `PUBLISH_CRATES` |

The first container image is private. Make it public once in the settings of the package on GitHub.
