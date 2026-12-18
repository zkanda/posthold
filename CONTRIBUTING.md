# Contributing to Posthold

Thanks for helping. Posthold is early software and still small enough that
one person can read all of it.

## Before you start

- **A security problem?** Don't open an issue. Follow [SECURITY.md](SECURITY.md).
- **A bug:** open an issue with `posthold --version`, what you ran, and what
  `posthold check` printed. Leave out keys and passwords.
- **A new feature:** open an issue first. Posthold keeps one way of doing each
  thing, so a new option often means removing an old one, and that is worth
  agreeing on before the code.

## How the project works

[AGENTS.md](AGENTS.md) holds the rules, for people and coding agents alike:
the principles, the build and test commands, the code map, and how output is
worded. [docs/design.md](docs/design.md) says why Posthold works the way it
does; read the part your change touches.

In short:

- `posthold.toml` is the desired state; `apply` makes the server match it and
  `check` reports drift. A change usually needs both.
- Input becomes a type that can't hold an invalid value, at the boundary.
- Each external format is written and read in one place.

## Making a change

- One branch and one pull request per change.
- Before you push: `cargo fmt`, `cargo clippy --all-targets` with no
  warnings, `cargo test`, and `cargo deny check`. CI runs the same.
- Anything that touches Knot, Stalwart, ACME, systemd or the firewall: run
  it in the test bed too ([tests/bed/README.md](tests/bed/README.md)). It
  needs rootless podman, not a server. Say in the pull request what you ran.
- Update `docs/guide.md` and `docs/design.md` in the same pull request as the
  behavior they describe.
- If an operator would notice the change, add a line under Unreleased in
  `CHANGELOG.md`, written for the person running the server.

## License

Posthold is under the [AGPL-3.0](LICENSE). By contributing, you agree that
your contribution is under the same license.
