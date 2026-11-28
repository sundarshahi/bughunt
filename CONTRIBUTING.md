# Contributing to bughunt

Thanks for helping. The most useful contributions, in order:

1. **A false alarm or a missed bug.** A flag bughunt showed that is plainly noise, or a real bug it
   left out of the shortlist. Usually one line in a rule list and one test.
2. **A fuzz runner for another language** (Node with Jazzer.js, Python with Atheris, Ruby with
   Ruzzy, C with AFL++). See [Adding a language](#adding-a-fuzz-runner-for-a-language).
3. **Reading another route format** for `bughunt api` (today: `bin/rails routes` or an OpenAPI file).
4. **Bug reports** with the command you ran and the report it printed.

> **Never paste real findings from a private codebase, real tokens or real addresses** in an issue,
> a test or a commit. Use made-up examples like `app/models/order.rb`, `GET /api/v1/orders` and
> `http://localhost:3000`.

Please read [docs/design.md](docs/design.md) before changing behaviour: it says why each default is
what it is.

## Set up

Rust 1.85 or newer, on macOS or Linux.

```sh
git clone https://github.com/sundarshahi/bughunt
cd bughunt
cargo test
```

`cargo test` needs nothing else installed. It runs:

- unit tests beside the code in `src/`;
- [`tests/cli.rs`](tests/cli.rs), which runs the real binary against stand-ins for Opengrep and
  Schemathesis in a temporary folder. No network, no real scanner, nothing outside that folder.

To try your build on a real repo, install the outside tools (`cargo run -- doctor` lists them) and:

```sh
cargo run -- scan ~/code/some-repo
```

## Where things are

| File | What it does |
|---|---|
| `src/main.rs` | The command line, exit status, and which layer runs. |
| `src/scan.rs` | Runs Opengrep, then the shortlist: noise rules, unshipped paths, the baseline. |
| `src/api.rs` | The host check, routes to OpenAPI, runs Schemathesis, reads its report. |
| `src/fuzz.rs` | Finds and runs a repo's fuzz targets (Rust, Go) and reads their logs. |
| `src/finding.rs` | The one shape every layer reports in. |
| `src/output.rs` | Text, JSON and SARIF. |
| `src/config.rs` | `bughunt.toml`. |
| `src/tools.rs` | Finding and running outside tools; fingerprints. |
| `src/doctor.rs` | `bughunt doctor`. |

## Changing what counts as noise

The shortlist is the product: a scanner's raw output is mostly noise, and a list nobody reads finds
nothing.

1. Add a test in `src/scan.rs` (or `src/api.rs`) with the flag that should or should not be shown.
   Watch it fail.
2. Change the rule list.
3. Remember the direction of safety: **when unsure, show it.** A false alarm costs a minute of
   reading; a hidden finding can cost a breach. Leave a rule out by default only when it is about
   style or housekeeping, never because it is often wrong about security.
4. Everything left out must stay counted in the report (`left out: …`).

## Adding a fuzz runner for a language

A runner in `src/fuzz.rs` does three things:

1. **Detects** the targets from files the repo already has (no bughunt-specific layout).
2. **Runs** each target for the given seconds, at low priority, with its output in a log file.
3. **Reads the log** in a small pure function (like `libfuzzer_outcome`) that returns how many
   inputs ran and whether one failed, with tests for a clean run, a crash, a hang, and a run that
   never started.

A run that never started is a failure, not a clean result.

## Before you open a pull request

```sh
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
```

- Keep changes small and focused; one pull request per change.
- A bug fix comes with a test that fails without the fix.
- A behaviour change updates `docs/design.md`, the site in `site/` if users see it, and `CHANGELOG.md`.
- Anything that touches the host check, the read-only default or the token keeps its test in
  `tests/cli.rs` and says so in the pull request.
- Comments explain *why* in a line or two; longer explanations belong in the pull request.

## The website

`site/` is plain HTML and one CSS file; there is no build step. Every colour, size and space comes
from the variables at the top of `site/style.css`. Preview by opening `site/index.html` in a browser.
It is published to GitHub Pages by [`.github/workflows/pages.yml`](.github/workflows/pages.yml) on
every push to `main` that changes `site/`.

## Releasing (maintainers)

1. Update the version in `Cargo.toml` and move `CHANGELOG.md` entries under it.
2. Commit, then tag: `git tag v0.2.0 && git push origin v0.2.0`.
3. The [release workflow](.github/workflows/release.yml) builds macOS and Linux binaries (x86_64 and
   arm64), adds SHA-256 checksums and publishes the GitHub release that `install.sh` downloads.

## Security issues

Please don't open a public issue. See [SECURITY.md](SECURITY.md).

## Licence

By contributing you agree that your work is licensed under MIT or Apache-2.0, at the user's choice,
like the rest of bughunt.
