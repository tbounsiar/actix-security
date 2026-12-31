## What and why

<!-- What does this change, and why is it needed? Link the issue if there is one. -->

## Checklist

- [ ] `cargo fmt --all`, `cargo clippy --workspace --all-features --all-targets -- -D warnings` and `cargo test --workspace --all-features` pass
- [ ] `CHANGELOG.md` has an entry under `[Unreleased]` (for user-visible changes)
- [ ] Docs updated (rustdoc, book in `docs/`, example README) where behaviour changed
- [ ] For authentication or authorization changes: a test shows that a request that should be denied is denied
