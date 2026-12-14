# Releasing

`neotales/rs-vaelx-audit` ships three crates in dependency order from immutable
annotated `vVERSION` tags on the `dev` lineage, never from a branch or an
uncommitted working tree. Publishing authenticates with a short-lived crates.io
token exchanged over OIDC; there is no `CARGO_REGISTRY_TOKEN` secret in this
repository.

Repository automation pins VaelJS `v0.0.0-alpha.15` (SHA-256 and exact version
verified) and Rust `1.100.0` (MSRV `1.100`). Scripts take environment overrides
rather than trailing CLI arguments.

## Publishable crates and order

All three workspace crates carry the same literal version and are published one
at a time in topological order:

| Order | Crate | Directory | Internal workspace dependencies |
| ---: | --- | --- | --- |
| 1 | `vaelx-audit-core` | `audit-core/` | none |
| 2 | `vaelx-audit` | `audit/` | `vaelx-audit-core` |
| 3 | `vaelx-audit-sink-dbapi` | `audit-sink-dbapi/` | `vaelx-audit-core` (normal), `vaelx-audit` (dev) |

Both `[workspace.dependencies]` sibling pins in root `Cargo.toml`
(`vaelx-audit-core` and `vaelx-audit`) must move together with all three member
`[package] version` fields (`=VERSION` for lockstep workspace siblings at `0.1.0+`).
Both `.github/scripts/check-release-tag.vts` and `.github/scripts/publish-plan.vts`
verify all three package versions, MSRV `1.100`, topological order, and
`[workspace.dependencies]` sibling pins.

## Prepare and rehearse

1. On `dev`, update all three `[package] version` values and the
   `vaelx-audit-core` / `vaelx-audit` pins in `[workspace.dependencies]` in lockstep,
   refresh `Cargo.lock`, and review any dependency changes.
2. Run the local checks in `AGENTS.md` from that clean checkout and commit the
   verified candidate.
3. Run `release.yml` via `workflow_dispatch` as a rehearsal. Dispatch on either a
   branch or a tag runs `check` (pins, gate fixtures, MSRV, format, Clippy,
   per-crate feature matrix tests and doctests, warning-denied rustdoc,
   `cargo deny --locked check`, `cargo audit --deny yanked`, leaf dry-run, and
   `cargo package --locked --no-verify` for all three crates) and never enters
   `version` or `publish`.
4. Only after full CI, `action-pins`, and `audit` are green on that commit,
   create an immutable annotated `vVERSION` tag and push it:

   ```sh
   git tag -a v0.1.0 -m "v0.1.0"
   SSH_AUTH_SOCK=/run/user/1000/ssh-agent.socket git push origin dev
   SSH_AUTH_SOCK=/run/user/1000/ssh-agent.socket git push origin v0.1.0
   ```

   Never delete, move, or reuse a release tag.

## What the release workflow enforces

- Both `version` and `publish` require
  `github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')`.
- `version` checks out with `fetch-depth: 0` and `persist-credentials: false`,
  verifies that `refs/tags/$TAG` is an annotated `tag` object pointing at
  `$GITHUB_SHA`, verifies `$GITHUB_SHA` is an ancestor of `origin/dev`, and
  validates `TAG=vVERSION` against all three manifests and
  `[workspace.dependencies]`.
- `publish` requires `needs: [check, version]`, holds `id-token: write` only in
  that job, uses `persist-credentials: false`, sets `cache: "false"` on
  `setup-rust`, sets `CARGO_TERM_COLOR: never`, and sets no GitHub environment
  (crates.io trusted publishers must have an empty environment).
- In `publish-plan.vts` order, each crate is packaged with
  `cargo package -p "$package" --locked --no-verify`, its `.crate` SHA-256 is
  computed, and `https://index.crates.io/va/el/$package` is verified via
  `.github/scripts/verify-sparse-index.vts`:
  - Before upload: only an exact, single, non-yanked matching name/version/SHA-256
    permits skipping upload; mismatched, yanked, duplicate, malformed, or
    unreachable responses fail closed.
  - Upload runs once per crate with `cargo publish -p "$package" --locked --no-verify`.
  - After upload (or on an `already uploaded` / lost-response condition), bounded
    sparse-index polling must verify the exact archive SHA-256 before advancing to
    the next dependent crate.

## Recovery (reconcile before retrying)

Multi-crate publishing is not atomic. If a run fails partway through:

1. Inspect the failed step logs and `GITHUB_STEP_SUMMARY` (`status=VERIFIED` /
   `status=FAILED` lines with crate, version, commit, and `.crate` SHA-256).
2. Reconcile against the sparse index before retrying: verify whether the
   interrupted crate actually landed with the exact SHA-256 built from the tag.
   Never blindly replay an ambiguous upload, delete/move the tag, or bump the
   version just because a runner or token expired.
3. Re-run the failed `release.yml` workflow on the same immutable tag: already-verified
   crates with matching non-yanked digests are skipped and publishing resumes at the
   first absent crate.
4. Only if an already-uploaded archive or tag points at wrong source bytes should
   you preserve the old tag and prepare a separately reviewed new patch version
   across all three crates and `[workspace.dependencies]`.

## First publish of a new crate

crates.io trusted publishing cannot create a brand-new crate. Any brand-new crate
must first be uploaded manually at `0.0.0-alpha.0` in dependency order through
`/home/dev/work/rs/publish.sh <dir>`, configured with a trusted publisher (`neotales`,
`rs-vaelx-audit`, `release.yml`, empty environment), and switched to Trusted
Publishing Only mode. Do not run `publish.sh` again once a crate exists on
crates.io.

## What is not allowed

- No `pull_request_target` or `workflow_run`.
- No long-lived `CARGO_REGISTRY_TOKEN` in repository secrets.
- No publishing from a branch, dirty tree, or `workflow_dispatch`.
- No deleting, moving, or force-pushing release tags.
- No `[patch]`, local registry, or unversioned sibling path dependencies.
