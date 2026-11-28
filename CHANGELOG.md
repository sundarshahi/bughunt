# Changelog

## 0.2.0 — 2026-11-28

Rewritten from a shell script with Python helpers into one program.

- One binary with `--help` and `--version`; `cargo install --path .`.
- Reports as text, JSON or SARIF (`--format`, `--output`).
- Exit status 0 nothing found, 1 findings, 2 could not run.
- Baseline: `scan --baseline FILE` reports only findings not yet reviewed; `--update-baseline`
  records the current ones. A finding keeps its identity when its line moves.
- `bughunt.toml` per repo for extra ignore patterns, the baseline, API rules and fuzz time.
- `api` reports how much of the API was really reached, not only the failures.
- `api` passes the login token through the environment, never on a command line.
- Tests: unit tests for each layer and end-to-end tests of the binary against stand-in tools.
- A repo's `bughunt.toml` can only name a baseline that is a plain file inside the repo.
- Open-source release: MIT or Apache-2.0, website, contribution guide, security policy, release
  builds for macOS and Linux with checksums, and `install.sh`.

Fixed from 0.1:

- The host check could be tricked by `http://localhost:80@other-host/`: the request goes to
  `other-host`, and 0.1 read it as `localhost`.
- A rules folder whose path looked like a style rule (`…/prefer-x/…`) hid every finding.
- A 501 answer to a made-up HTTP method was dropped only for one web server's wording; any
  server's is now recognised, and a 501 to the operation's own method is kept.
- A login check answered 429 (rate limited) was reported as a missing login check.
- Files and rules the scanner could not read were not mentioned.

## 0.1.0 — 2026-11-28

First version: a shell script with `doctor`, `scan`, `api` and `fuzz`.
