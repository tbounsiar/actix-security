# Contributing

Changes go through pull requests from a fork. Only the maintainer merges into `main`.

To report a vulnerability, do not open an issue or a pull request: follow [SECURITY.md](SECURITY.md).

## Workflow

1. Fork `tbounsiar/actix-security` on GitHub and clone your fork.
2. Add the upstream remote and start each change from an up-to-date `main`:

   ```bash
   git remote add upstream https://github.com/tbounsiar/actix-security.git
   git fetch upstream
   git switch -c feat/<short-name> upstream/main
   ```

3. Push the branch to your fork and open a pull request against `main`.
4. Keep the branch up to date by rebasing on `upstream/main`, then force-push to your fork.

The first pull request from a new contributor waits for the maintainer to approve the CI run. CI runs without repository secrets.

A pull request can be merged once the required checks pass (tests on stable, beta and 1.89.0, Clippy, Rustfmt, documentation, examples, dependency audit) and every review conversation is resolved.

## Before opening a pull request

```bash
cargo fmt --all
cargo clippy --workspace --all-features --all-targets -- -D warnings
cargo test --workspace --all-features
```

If you changed the book in `docs/`, also run `mdbook build docs`.

## Conventions

- Rust edition 2021, MSRV 1.89. Don't use language or std features newer than 1.89, and check a dependency's `rust-version` before bumping it.
- Add dependencies with `cargo add`, and commit `Cargo.lock` with the manifest change that caused it.
- A new optional capability goes behind a Cargo feature in `core/Cargo.toml`, mirrored in `actix-security/Cargo.toml` and listed in `full` in both.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/): `feat(scope): ...`, `fix: ...`, `docs: ...`, imperative and lowercase.
- Add an entry under `[Unreleased]` in `CHANGELOG.md` for any user-visible change.
- Public items get `///` docs. New modules start with `//!` docs that include a `# Spring Security Comparison` section.
- Tests: unit tests in a `#[cfg(test)] mod tests`, integration tests in `test/tests/` or `examples/tests/` with `#[actix_web::test]`.
- Property tests: the functions that read a path, a pattern, an expression or a network are also checked on generated inputs (`core/tests/parser_property_tests.rs`, `test/tests/path_spelling_property_tests.rs`). A new way to spell an input goes into their lists of pieces; a failing case becomes an example test with its fix.

## Security-sensitive changes

This crate decides who gets access. In a pull request that touches authentication or authorization:

- checks must fail closed: an error, a missing configuration or unexpected input denies access;
- compare secrets with the helpers in `core/src/http/security/constant_time.rs`;
- never log secrets, tokens or passwords;
- add a test showing that a request that should be denied is denied.

## License

By contributing, you agree that your contributions are dual-licensed under the MIT License and Apache License 2.0, like the rest of the project.
