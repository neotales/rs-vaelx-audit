# Repository checks

Three publishable workspace crates in dependency order: `vaelx-audit-core` ->
`vaelx-audit` -> `vaelx-audit-sink-dbapi`; integration branch `dev`. Pin Rust
`1.100.0` (`rust-toolchain.toml`) and MSRV `1.100`. Use VaelJS `v0.0.0-alpha.15`
for automation, synchronous `node:fs` / `vael:exec`, and environment variables
rather than trailing script arguments. Do not restore mutable build caches in
the OIDC `publish` job.

For local checks:

```sh
export TMPDIR=/home/dev/work/tmp/vaelx CARGO_BUILD_JOBS=2
vjs .github/scripts/check-action-pins.vts
vjs .github/scripts/check-msrv.vts
# Set TAG to v plus the candidate's actual version:
TAG=v0.0.0-alpha.3 vjs .github/scripts/check-release-tag.vts
vjs .github/scripts/publish-plan.vts
vjs .github/scripts/test-release-gates.vts
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets --all-features -- -D warnings
cargo clippy --workspace --locked --all-targets --no-default-features -- -D warnings
cargo test -p vaelx-audit-core --locked --no-default-features --all-targets
cargo test -p vaelx-audit-core --locked --no-default-features --doc
cargo test -p vaelx-audit-core --locked --no-default-features --features tracing --all-targets
cargo test -p vaelx-audit-core --locked --no-default-features --features tracing --doc
cargo test -p vaelx-audit --locked --no-default-features --all-targets
cargo test -p vaelx-audit --locked --no-default-features --doc
for feature in tracing hash-chain; do
  cargo test -p vaelx-audit --locked --no-default-features --features "$feature" --all-targets
  cargo test -p vaelx-audit --locked --no-default-features --features "$feature" --doc
done
cargo test -p vaelx-audit --locked --all-targets
cargo test -p vaelx-audit --locked --doc
cargo test -p vaelx-audit --locked --all-features --all-targets
cargo test -p vaelx-audit --locked --all-features --doc
cargo test -p vaelx-audit-sink-dbapi --locked --no-default-features --all-targets
cargo test -p vaelx-audit-sink-dbapi --locked --no-default-features --doc
for feature in sqlite postgres mysql mariadb mssql clickhouse libsql; do
  cargo test -p vaelx-audit-sink-dbapi --locked --no-default-features --features "$feature" --all-targets
  cargo test -p vaelx-audit-sink-dbapi --locked --no-default-features --features "$feature" --doc
done
cargo test -p vaelx-audit-sink-dbapi --locked --no-default-features --features all-databases --all-targets
cargo test -p vaelx-audit-sink-dbapi --locked --no-default-features --features all-databases --doc
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --no-default-features --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --locked --all-features --no-deps
cargo deny --offline --locked check
cargo audit --deny yanked --ignore RUSTSEC-2025-0134 --ignore RUSTSEC-2026-0543 --ignore RUSTSEC-2026-0555 --ignore RUSTSEC-2024-0436
cargo publish --dry-run --locked -p vaelx-audit-core
cargo package --locked --no-verify -p vaelx-audit-core
cargo package --locked --no-verify -p vaelx-audit
cargo package --locked --no-verify -p vaelx-audit-sink-dbapi
```

The gate fixtures are offline and never upload. They must also work with
`TMPDIR` unset. CI covers Linux/macOS/Windows; VaelJS setup is Linux-only.
See `RELEASE.md` for rehearsal, immutable annotated tags, `origin/dev` lineage
checks, and sparse-index archive provenance. Never push, tag, or publish
without approval.
