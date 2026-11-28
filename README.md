# bughunt

**Find bugs three ways, with one command.** No single technique finds every bug, so bughunt reads
your code, attacks your running API and fuzzes your parsers, then gives you one short list worth
reading, and tells you honestly what it did not reach. Any language. Local, open source.

[![ci](https://github.com/sundarshahi/bughunt/actions/workflows/ci.yml/badge.svg)](https://github.com/sundarshahi/bughunt/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

**Docs: [sundarshahi.github.io/bughunt](https://sundarshahi.github.io/bughunt/)**

```
$ bughunt scan .
4,210 raw flags in 1,930 files; 12 worth reading (3 from high-confidence rules)
left out: 2,140 style or housekeeping, 1,762 from broad rules (--broad), 296 in files that are not shipped, 0 already reviewed

HIGH sql-injection        app/models/order.rb:41  | Order.where("id = #{params[:id]}")

$ bughunt api --url http://localhost:3000 --spec openapi.json
120 operations tested with 1,430 generated cases
  41 only ever answered "not found": no matching records in this database, so barely tested
  at most 67 were really exercised

HIGH login-not-checked    GET /api/reports  | [200] OK
     curl -X GET http://localhost:3000/api/reports
```

- **A shortlist, not a dump.** A scanner's raw output is about 99% noise. bughunt leaves out style
  rules and files that are not shipped, counts what it left out, and shows the rest.
- **Honest about coverage.** An endpoint that only said "not found" was not tested; a fuzz target
  that never built did not pass. Each report says how much was really reached.
- **Only new findings.** Review the list once, record it, and from then on only new flags are
  reported, even when the code around the old ones moves.
- **Safe by default.** The API layer refuses any host but this machine, only reads unless told
  otherwise, and never puts your login token on a command line.
- **Made for CI.** Text, JSON or SARIF; exit status 0 nothing found, 1 findings, 2 could not run.

| Command | What it does | Finds |
|---|---|---|
| `bughunt scan <repo>` | Reads the code (Opengrep, 30+ languages) and cuts ~99% noise down to a shortlist | Injection, unsafe output, weak crypto, missing checks |
| `bughunt api --url …` | Attacks a running REST, GraphQL or gRPC API with thousands of generated requests (Schemathesis) | Crashes, endpoints that skip the login check, one user reading another's data, and with `--full` every method, check and multi-step sequence |
| `bughunt fuzz <repo>` | Runs the repo's own fuzz targets in eight languages, or any fuzzer you name | Crashes, hangs, and broken promises in parsers |
| `bughunt audit <repo>` | Every layer that can run, as one report | All of the above, with fix advice |


## Install

```sh
curl -fsSL https://raw.githubusercontent.com/sundarshahi/bughunt/main/install.sh | sh
bughunt doctor
```

macOS and Linux. The script checks the download's SHA-256 before installing to `~/.local/bin`.
From source: `cargo install --git https://github.com/sundarshahi/bughunt` (Rust 1.85 or newer).

Each layer runs outside tools (Opengrep, Schemathesis through `uv`, and each language's own
fuzzer); `bughunt doctor` says which are missing and how to get them. You only need the ones you use.

## Use

```sh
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
```

**Reports.** Every command takes `--format` and `--output FILE`:

| Format | For |
|---|---|
| `text` (default) | reading in a terminal |
| `markdown` | a pull request comment or a CI job summary |
| `html` | one self-contained page to send someone; it fetches nothing |
| `json` | scripts |
| `sarif` | GitHub's code-scanning tab and most security dashboards |

Each finding comes with its evidence, what to do about it, and its weakness ids (CWE, OWASP) where
the rule has them. A fuzz finding says how to replay the failing input.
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

- `api` refuses any host that is not this machine (`localhost`, `127.0.0.1`, `*.localhost`,
  `*.test`). `--allow-host H` permits one named test environment. Never production: it sends
  thousands of malformed requests.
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

## Not in here yet

- An AI pentest agent and AI-feature tests (prompt injection): both need a model key and a budget.
- Java `@FuzzTest` in a Maven or Gradle build, and C or C++ projects with their own build: give
  those as a `[[fuzz.target]]` command for now.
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
