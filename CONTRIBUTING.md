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

Rust 1.88 or newer, on macOS or Linux.

```sh
git clone https://github.com/sundarshahi/bughunt
cd bughunt
cargo test
```

`cargo test` needs nothing else installed, and touches neither the network nor a real scanner. It runs:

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
| `src/scan.rs` | Runs Opengrep, then the shortlist: style rules, broad rules, unshipped paths, the baseline. |
| `src/api.rs` | The host check, routes to OpenAPI, runs Schemathesis, reads its report. |
| `src/fuzz/mod.rs` | Runs fuzz targets and reads each engine's result (libFuzzer, Go, AFL++, PHP-Fuzzer). |
| `src/fuzz/langs.rs` | One function per language: finds its targets and builds the command for each. |
| `src/deps.rs` | Runs osv-scanner; one finding per package, rated by its worst CVE. |
| `src/secrets.rs` | Runs gitleaks on the files and the git history. |
| `src/infra.rs` | Runs trivy (containers, Kubernetes, cloud templates) and zizmor (CI workflows). |
| `src/web.rs` | Crawls a running web app (katana) and attacks it (nuclei); groups the raw matches. |
| `src/ai.rs` | Prompt-injection tests, the pentest agent on the person's AI tool, and `bughunt probe`. |
| `src/lab.rs` | The lab: writes and starts the shop, runs every layer, scores against the answer key. |
| `src/audit.rs` | `bughunt audit`: every layer into one report. |
| `src/progress.rs` | Steps of a run, progress for the live screen, skip and stop. |
| `src/tui.rs` | The terminal screens: start, a run as it happens, summary, findings, lab score. |
| `src/finding.rs` | The one shape every layer reports in. |
| `src/output.rs` | Text, JSON, SARIF, Markdown and HTML. |
| `src/config.rs` | `bughunt.toml`. |
| `src/tools.rs` | Finding and running outside tools; fingerprints. |
| `src/doctor.rs` | `bughunt doctor`. |
| `tests/cli.rs` | The real binary against stand-ins for the outside tools. |
| `tests/e2e.sh`, `examples/` | Each language's runner against its real fuzzer. |
| `fuzz/` | Fuzz targets for bughunt's own parsers and report writer. |

## Changing what counts as noise

The shortlist is the product: a scanner's raw output is mostly noise, and a list nobody reads finds
nothing.

1. Add a test in `src/scan.rs` (or `src/api.rs`) with the flag that should or should not be shown.
   Watch it fail.
2. Change the rule list.
3. Remember the direction of safety: **when unsure, show it.** A false alarm costs a minute of
   reading; a hidden finding can cost a breach. Leave a rule out by default only when it is not
   about security, or when its own likelihood and impact rate it low; never because it is often
   wrong about security.
4. Everything left out must stay counted in the report (`left out: …`).

## Adding a fuzz runner for a language

Run the fuzzer by hand first and keep its real output: two of the runners here would have been
wrong if written from the fuzzer's documentation alone. Then:

1. **A function in `src/fuzz/langs.rs`** that finds the targets from what a harness for that
   fuzzer contains (no bughunt-specific layout), says what is missing when its tools are not
   installed, and builds the command for each target. Add it to `detect` and `KEYS`.
2. **A reader in `src/fuzz/mod.rs`**, only if the fuzzer is not libFuzzer underneath: a small pure
   function that returns how many inputs ran and whether one failed, with tests for a clean run, a
   crash, and a run that never started. A run that never started is a failure, not a clean result.
3. **An example in `examples/<language>/`** with a target named `sound` that holds a real promise
   and one named `planted` with a bug a fuzzer finds in seconds.
4. **A line in the `runners` matrix in `.github/workflows/ci.yml`** that installs the fuzzer.
   `tests/e2e.sh <language>` then proves it: sound is clean, planted is found after it has run.

A fuzzer that fits none of this can always be used through `[[fuzz.target]]`.

## Fuzzing bughunt itself

Anything that reads text bughunt did not write (an address, a tool's output, a log, a repo's file
names) gets a target in `fuzz/fuzz_targets/` that checks a promise, not only "did not crash":

```sh
cargo +nightly fuzz list
cargo +nightly fuzz run host fuzz/corpus/host fuzz/seeds/host -- -dict=fuzz/bughunt.dict -max_total_time=60
# or, with bughunt itself:
bughunt fuzz . --only rust
```

When a target fails, fix the cause, add a unit test with the input, and copy the failing input
into `fuzz/seeds/<target>/`.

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
