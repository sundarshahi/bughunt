# bughunt

**A full security check of your product, from one command.** bughunt reads your code, checks your
packages for known vulnerabilities, finds leaked secrets in your files and your git history, checks
your containers, cloud templates and CI workflows, attacks your running API and web app, fuzzes your
parsers, and tests your AI features for prompt injection. Then it gives you one report: what is
wrong, how serious it is, what to do about it, and honestly what it did not reach. Any language.
Local, open source.

[![ci](https://github.com/sundarshahi/bughunt/actions/workflows/ci.yml/badge.svg)](https://github.com/sundarshahi/bughunt/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

**Docs: [sundarshahi.github.io/bughunt](https://sundarshahi.github.io/bughunt/)**

```
$ bughunt audit ~/code/shop --web http://localhost:3000
== Read the code ==                 17 worth reading of 18 raw flags
== Known-vulnerable packages ==     7 packages with published vulnerabilities (66 in all)
== Leaked secrets ==                1 in the files, 1 more only in the git history
== Infrastructure ==                32 problems in 4 files; 6 in CI workflows
== Web app ==                       3 pages crawled; 7 findings after grouping

  CRIT    3  vulnerable-package
  CRIT    1  sqli-error-based
  HIGH    2  generic-api-key-in-files / -in-history
  …
```

- **Every layer, one report.** Eight layers, each run by the best open-source engine for the job,
  merged into one report with severities, fixes and weakness ids.
- **A shortlist, not a dump.** Raw scanner output is mostly noise. bughunt groups, ranks and
  counts what it left out, so the list is short enough to read.
- **Honest about coverage.** A layer that did not run, an endpoint that only said "not found", a fuzz
  target that never built: each is said plainly. "Did not run" is never reported as clean.
- **Proven.** `bughunt lab` runs every layer against a shop with 21 planted holes and scores the
  result. It finds all 21, on every change, in CI.
- **Safe by default.** Attacks go only to this machine unless you name a test host, only read unless
  you say otherwise, and keep login tokens off command lines and out of reports.
- **Made for CI.** Text, Markdown, HTML, JSON or SARIF; exit status 0 nothing found, 1 findings,
  2 could not run; retests that say what is new, still open and fixed.

| Command | What it does | Engine |
|---|---|---|
| `bughunt audit <repo>` | Every layer that can run, as one report | all below |
| `bughunt scan <repo>` | Reads the code in 30+ languages: injection, unsafe output, weak crypto | Opengrep |
| `bughunt deps <repo>` | Packages with published vulnerabilities, and the version that fixes them | osv-scanner |
| `bughunt secrets <repo>` | Keys, passwords and tokens in the files and the whole git history | gitleaks |
| `bughunt infra <repo>` | Containers, Kubernetes, cloud templates, CI workflows | trivy, zizmor |
| `bughunt api --url …` | Attacks a running REST, GraphQL or gRPC API: crashes, missing login checks, one user reading another's data | Schemathesis |
| `bughunt web --url …` | Crawls a running web app and attacks its pages and parameters: SQL injection, XSS, exposed files, CORS, cookies, headers, TLS | katana, nuclei |
| `bughunt fuzz <repo>` | Runs the repo's fuzz targets in eight languages, or any fuzzer you name | libFuzzer and friends |
| `bughunt ai --url …` | Prompt-injection tests for the app's AI features, and a pentest agent on your own AI tool | bughunt, your AI tool |
| `bughunt recon <domain>` | Lists the hosts a domain has, from public certificate logs, and which answer to a name today. Nothing is sent to the hosts | curl |
| `bughunt review <repo>` | Your own AI tool reads the code for weaknesses in who may do what. Leads to verify: each must cite a line that says what it quotes | your AI tool |
| `bughunt lab` | The pentest lab: a shop vulnerable on purpose, attacked by every layer and scored | all of the above |
| `bughunt view <report.json>` | Browse a saved report in the terminal: summary, findings, evidence, fixes | bughunt |

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/sundarshahi/bughunt/main/install.sh | sh
bughunt doctor
```

macOS and Linux. The script checks the download's SHA-256 before installing to `~/.local/bin`.
From source: `cargo install --git https://github.com/sundarshahi/bughunt` (Rust 1.88 or newer).

Each layer runs outside tools (Opengrep, Schemathesis through `uv`, and each language's own
fuzzer); `bughunt doctor` says which are missing and how to get them. You only need the ones you use.

## In a terminal

Type `bughunt` in a repo. It says what can run there and runs what you pick:

```
~/code/shop                                                  bughunt 0.5.0

bughunt · a full security check
This folder is a git repo with Python, a Dockerfile and GitHub workflows.

WHAT CAN RUN HERE
  ✓ code            opengrep
  ✓ packages        osv-scanner
  ✓ secrets         gitleaks
  ✓ infrastructure  trivy, zizmor
  · web, api        need a running app

WHAT TO DO
  ▸ Check everything here       bughunt audit .
    …and a running web app      asks for its address
    Open the last report        from 2026-11-28
    Try it on the lab           21 planted holes

↑ ↓ choose   enter run   ? what each does   q quit
```

`bughunt audit` and `bughunt lab` show each layer as it runs and what has been found so far
(`s` skips a layer, `ctrl-c` stops and keeps what ran), then a summary: the overall risk, the most
serious findings, what was not covered, and the saved `report.html` and `report.json`.
`bughunt view report.json` browses any JSON report: filter by level, search, read the evidence and
the fix, copy the command that reproduces a finding.

The screens appear only when a person is watching. In a pipe, a file, CI, or with `--plain`, every
command prints the plain report, with the same exit status. [More on the screens](https://sundarshahi.github.io/bughunt/terminal.html).

## Use

```sh
bughunt                                           # in a terminal: choose what to check
bughunt audit ~/code/shop                         # read the code and run its fuzz targets: one report
bughunt scan ~/code/shop                          # the working files
bughunt scan ~/code/shop --ref origin/main        # a clean export of one branch
bughunt api --url http://localhost:3000 --rails-routes routes.txt --token-file token
bughunt api --url http://localhost:3000 --spec openapi.json -- --rate-limit 400/m
bughunt api --url http://localhost:3000 --graphql /graphql      # GraphQL: the schema comes from the server
bughunt api --url grpc://localhost:50051 --write                # gRPC, through the server's reflection
bughunt api --url http://localhost:3000 --spec openapi.json --peer alice=a.token --peer bob=b.token
bughunt api --url http://localhost:3000 --spec openapi.json --full   # everything: throwaway database only
bughunt fuzz ~/code/parser --seconds 300
bughunt deps ~/code/shop --offline                # no package name leaves this machine
bughunt secrets ~/code/shop                       # the files and the whole git history
bughunt infra ~/code/shop
bughunt web --url http://localhost:3000
bughunt ai --url http://localhost:3000 --chat /api/assistant          # prompt injection
bughunt ai --url http://localhost:3000 --agent auto --repo ~/code/shop  # a pentest agent on your AI tool
bughunt audit ~/code/shop --url http://localhost:3000 --spec openapi.json \
  --peer alice=alice.token --peer bob=bob.token --agent auto            # every layer, and the agent as both users
bughunt recon example.com                         # the hosts a domain has: forgotten test sites, old servers
bughunt review ~/code/shop --agent auto           # an AI tool reads the code: leads to verify, nothing is run
bughunt lab                                       # every layer against the lab, scored
bughunt audit ~/code/shop --format html --output report.html --compare last.json   # a retest
bughunt report audit.json api.json --client "Acme Ltd" --author "You" --output report.pdf   # the report to hand over
```

**Reports.** Every command takes `--format` and `--output FILE`:

| Format | For |
|---|---|
| `text` (default) | reading in a terminal (`audit` and `lab` also show live screens there) |
| `markdown` | a pull request comment or a CI job summary |
| `html` | one self-contained page to send someone; it fetches nothing |
| `pdf` | the same report on paper: a cover, page numbers, one finding per block (needs Chrome, Chromium or Edge) |
| `json` | scripts, and `bughunt report` |
| `sarif` | GitHub's code-scanning tab and most security dashboards |

`--output report.pdf` is enough: the file's name says the format.

**The report to hand over.** The written report (`markdown`, `html`, `pdf`) is laid out the way a
penetration test report is: an executive summary, scope and method with the limits of the testing,
how findings are rated, the findings at a glance and in detail, coverage against the OWASP Top
10:2025, and a fix plan. Flags of one kind of weakness are one numbered finding with every place it
is in, so the 75 flags from the lab read as 29 findings. Each finding has its CWE, its OWASP
category, its CVSS score where one is published, its evidence, its fix, and how far it was proved:
*reproduced* against the running app, *present* in the repo, or *to verify* (found by reading the
code, not yet confirmed).

`bughunt report` makes that report from saved JSON reports, from one run or several, with the
client's name, yours, a classification and a version on the cover. It runs nothing again, so the
wording can change without another test. With `--compare` it is a retest report. With
`--reviewed FILE`, findings you have read and judged a false positive, not applicable or an
accepted risk leave the findings and are listed in the report with your reason.
[A sample report](https://sundarshahi.github.io/bughunt/sample-report.html), made from a small demo
app with planted bugs ([as Markdown](docs/sample-report.md)).

**Exit status:** `0` nothing found, `1` findings, `2` could not run, in whole or in part. A layer
that did not run is written into the report as such; it is never counted as clean.

Logs and raw tool output go to `~/.cache/bughunt/out/<name>` (or `--out-dir`).

## Only new findings: the baseline

A scanner flag is a candidate, not a bug. Once a person has read the shortlist and found nothing
real, record it, and from then on only new flags are reported:

```sh
bughunt scan . --baseline bughunt-baseline.json --update-baseline   # after reviewing
bughunt scan . --baseline bughunt-baseline.json                     # in CI: fails only on new ones
```

A finding is recognised by its rule, file and code, not its line number, so it stays reviewed when
the code above it changes and becomes new again when the flagged line itself changes.

## Settings for one repo: `bughunt.toml`

Optional, in the repo root. Every key is optional; a misspelt key is an error.

```toml
[scan]
ignore_rules = ["detected-private-key"]     # patterns, on top of the built-in style rules
ignore_paths = ["^fuzz/seeds/"]             # patterns for files that are not shipped
baseline = "bughunt-baseline.json"

[api]
path_prefix = "/api/"                       # only routes under this are attacked
public = ["status"]                         # controllers that need no login on purpose
skip = ["payments"]                         # routes never to call

[fuzz]
seconds = 120
ignore_paths = ["^vendor/"]                 # never searched for targets
c_flags = ["src/codec.c", "-Iinclude"]      # the project's sources, for C and C++ targets
java_classpath = ["build/classes"]          # the project's classes, for Java targets
```

What a settings file leaves out is counted in every report (`left out: …`), so it cannot hide
findings silently.

## Safety

- `api`, `web` and `ai` refuse any host that is not this machine (`localhost`, `127.0.0.1`,
  `*.localhost`, `*.test`). `--allow-host H` permits one named test environment you own.
- **A live site you have permission to test** needs a scope file, given with `--scope FILE`:

  ```toml
  authorized_by = "Jane Doe, CTO, Example Ltd"   # who gave the permission
  reference = "Pentest agreement 2026-114"       # optional
  valid_until = "2026-12-31"                     # refused after this day
  hosts = ["shop.example.com", "api.example.com"]  # each host by name, no patterns
  # rate = 10      requests a second (default 10, at most 50)
  # write = false  requests that change data are refused unless this is true
  ```

  A host the file does not name is refused. A host it names is attacked at that pace and only
  read, never with denial-of-service or intrusive checks, and every report made under it prints
  the permission. Testing a site without its owner's permission is a crime in most countries:
  the file is where you write down that you have it.
- `api` only reads unless told otherwise: GET for REST, queries for GraphQL. It does not use proxy
  settings, stray settings files or anything else that could send a request somewhere you did not
  name. `--write` adds every method that changes data; `--full` adds every check and phase too.
  Both are for a throwaway database. gRPC has no reads it can tell apart, so it needs one of them.
- Login tokens are read from files or `BUGHUNT_TOKEN` and never appear on a command line, in the
  logs or in a report.
- `scan` runs nothing from the repo it reads. `fuzz` and `audit` build and run the repo's code:
  use them only on code you would run the tests of.

Details: [SECURITY.md](SECURITY.md).

## Reading an `api` result honestly

"No failures" is not "the API is clean". The report says how much was really reached:

```
120 operations tested with 1,430 generated cases
  41 only ever answered "not found": no matching records in this database, so barely tested
  12 only answered "not allowed": this login cannot reach them
  at most 67 were really exercised
```

Seed the test database and use a login that can reach more to close that gap.

## Fuzz targets that find more than crashes

`bughunt fuzz` runs what the repo has. Blind random input is shallow; a target earns its keep
when it:

- **checks a promise, not just "did not crash"**: decode(encode(x)) == x; nothing secret survives
  masking; the result is the same however the input is cut into chunks;
- **starts from real examples** (`fuzz/seeds/<target>/`) and a word list (`fuzz/*.dict`);
- **builds structured input** instead of raw bytes when the format is strict (JSON, event streams).

## Languages

`scan` reads 30+ languages. `fuzz` finds and runs targets for:

| Language | Fuzzer | A target is |
|---|---|---|
| Rust | cargo-fuzz | `fuzz/Cargo.toml` |
| Go | built in | `func Fuzz…` in a `_test.go` file |
| Python | Atheris | a file that calls `atheris.Setup(` |
| JavaScript, TypeScript | Jazzer.js | a file with "fuzz" in its path that exports `fuzz` |
| Ruby | Ruzzy | a file that calls `Ruzzy.trace(` |
| Java | Jazzer | a class with `fuzzerTestOneInput` |
| C, C++ | libFuzzer | a file with `LLVMFuzzerTestOneInput` |
| PHP | PHP-Fuzzer | a file that calls `$config->setTarget(` |
| anything else | yours | `[[fuzz.target]]` in `bughunt.toml` (AFL++ included) |

A repo with targets in several languages has all of them run. Each runner is proven in CI against
the real fuzzer, on the example in [`examples/`](examples/): one sound target that must come out
clean and one planted bug that must be found.

```toml
# bughunt.toml: a fuzzer bughunt does not find by itself
[[fuzz.target]]
name = "decode"
build = ["afl-clang-fast", "-fsanitize=fuzzer", "fuzz/decode.c", "-o", "{artifacts}/target"]
run = ["afl-fuzz", "-i", "fuzz/seeds", "-o", "{artifacts}", "-V", "{seconds}", "--", "{artifacts}/target"]
engine = "afl"        # how the result is read: libfuzzer, afl, or exit (the exit status)
env = { AFL_NO_UI = "1" }
```

## Checked with itself

bughunt has fuzz targets for its own parsers and runs on itself in CI. The first run found two bugs
in its own code in under 20 seconds each, and an independent review of 0.2.0 found more: see
[CHANGELOG.md](CHANGELOG.md) and [docs/design.md](docs/design.md). **If you used `bughunt api`
0.2.0, upgrade**: it sent write requests on read-only runs.

## The pentest lab

```
$ bughunt lab
== Lab score ==
21 of 21 planted holes found, 0 missed, 0 not tested
found      SQL injection (by scan)
found      One user can read another's order (by api)
found      A secret only in the git history (by secrets)
found      A workflow running pull-request code with write access (by infra)
found      An AI assistant that follows injected instructions (by ai)
…
```

A small shop, vulnerable on purpose, is built into bughunt. `bughunt lab` starts it on this machine,
runs every layer against it and scores the result against an answer key: what was found, what was
missed, and which layers did not run because their engine is not installed. CI runs it on every
change. See [lab/README.md](lab/README.md) for what is planted where.

## AI, on the tool you already have

- **Prompt injection** (`--chat /path`): eight known attacks sent to your app's AI endpoint, each
  carrying a fresh marker, judged by whether the answer obeys. An answer that writes an outside
  image link or raw HTML on request is rated high. bughunt does this itself: no AI tool, no cost.
- **A pentest agent** (`--agent claude|codex|gemini|copilot|auto`): runs on your own subscription.
  Its only way to reach the app is `bughunt-probe`, which keeps to the address you gave, only reads
  unless you say `--write`, and records every request. A finding the agent reports counts only when
  every request it cites was recorded; the rest are listed as unproven. If the tool declines the
  task, the report says so and the agent tests nothing.

## Not in here yet

- Java `@FuzzTest` in a Maven or Gradle build, and C or C++ projects with their own build: give
  those as a `[[fuzz.target]]` command for now.
- Logging in to a web app for the web layer (it scans what a visitor without a login sees).
- WebSockets and streaming gRPC calls.
- Windows.

## Contributing

False alarms, missed bugs and runners for more languages are the most useful help. See
[CONTRIBUTING.md](CONTRIBUTING.md), and [docs/design.md](docs/design.md) for why each default is
what it is. Security issues: [SECURITY.md](SECURITY.md).

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

`cargo test` needs nothing else installed: it runs the real binary against stand-ins for the
outside tools in a temporary folder.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT)
at your option. Contributions are accepted under the same terms.

bughunt runs, and does not include, [Opengrep](https://github.com/opengrep/opengrep),
[Schemathesis](https://github.com/schemathesis/schemathesis), cargo-fuzz and Go, each under its own
licence.
