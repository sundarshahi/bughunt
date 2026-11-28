# How bughunt is built, and why

Read this before changing behaviour. Each default below was chosen for a reason, and most were
found by running the tool on real codebases.

## The problem

No single technique finds every bug:

- **Reading code** (static analysis) sees every file but cannot tell which flags matter. On a large
  codebase it prints thousands of lines, about 99% of them noise, and nobody reads them.
- **Attacking a running API** finds what really breaks, but only on the paths it reaches. It is
  blind to code no request touches.
- **Fuzzing** goes deepest, but only into the functions someone wrote a target for, and blind
  random input rarely gets past the first check.

So bughunt does all three behind one command, with one report shape and one exit status, and is
honest in each report about what that layer did not reach.

## It runs the best engine for each job; it does not rewrite them

| Layer | Engine | Why this one |
|---|---|---|
| `scan` | [Opengrep](https://github.com/opengrep/opengrep) | Open source, 30+ languages, follows data through a file (`--taint-intrafile`). |
| `api` | [Schemathesis](https://github.com/schemathesis/schemathesis) | Generates requests from an API description, checks properties, prints a command that reproduces each failure. |
| `fuzz` | libFuzzer through cargo-fuzz; Go's built-in fuzzer | Coverage-guided: keeps inputs that reach new code. |

bughunt's own work is everything around them: choosing safe defaults, cutting the result to what a
person should read, remembering what was already reviewed, and saying it in a form people and CI
both understand.

## The shortlist is the product

A list nobody reads finds nothing. `scan` leaves out, by default:

- **style and housekeeping rules** (translation strings, pinning, formatting): real, but not what a
  bug hunt is for;
- **files that are not shipped** (build scripts, fixtures, docs, generated output);
- **tests and dependencies**, which the scanner is told not to read at all.

Three rules keep this honest:

1. **When unsure, show it.** A false alarm costs a minute; a hidden finding can cost a breach. A
   rule is left out only for being about style, never for being often wrong about security.
2. **Everything left out is counted** in the report, and `--all` shows it.
3. **A rule is judged by its own name**, never by where the rules happen to be stored on disk.

What remains is still a list of candidates. The report says so: read the code behind each line
before calling it a bug.

## A finding has an identity: the baseline

A finding's fingerprint is made from its rule, its file and the text of the flagged line with
spacing collapsed. It does not include the line number.

- Code added above it: same finding, still reviewed.
- The flagged line itself changes: a new finding, reported again.

`--update-baseline` records the fingerprints a person has reviewed; `--baseline` then reports only
new ones. That is what makes the tool usable in CI on a codebase that already has two hundred
reviewed flags.

Known limit: two identical lines in one file share a fingerprint, so reviewing one reviews both.

## Attacking an API without hurting anything

`api` sends thousands of malformed requests. The defaults assume a mistake will be made:

- **Only this machine.** The address must be `localhost`, `127.0.0.1`, `::1`, `*.localhost` or
  `*.test`. One other host can be named with `--allow-host`. The host is read the way an HTTP client
  reads it (`http://localhost:80@example.com/` goes to `example.com`), and an address that clients
  read differently from each other (a backslash, a space) is refused, not guessed at.
- **Read-only.** Only GET is sent unless `--write` is given. When the description is made from a
  routes listing, routes that change things on a read (sign out, unsubscribe, tracking links,
  exports, webhooks) are left out of it.
- **The token stays private.** It is read from a file or `BUGHUNT_TOKEN` and handed to Schemathesis
  through the environment and a settings file that names the variable. It is never an argument,
  where any process on the machine could read it, and Schemathesis masks it in its own output.

### What counts as a finding

- A 5xx answer to a request the operation should handle.
- A 2xx answer to a request with no login, on an operation that needs one.

And what does not:

- A 501 to an HTTP method the operation does not have. The fuzzer probes made-up methods; refusing
  them is correct. A 501 to the operation's own method is kept.
- A 429. A rate-limited check proves nothing either way, so it is counted and the report says how
  to rerun.

### "No failures" is not "clean"

An operation that only ever answered "not found" (random ids, an empty test database) or "not
allowed" (this login cannot reach it) was barely tested. The report counts both and gives the
number that was really exercised. This line exists because a first run looked clean while half the
API had only said 404.

## Fuzzing: run what the repo has

`fuzz` adds no layout of its own. It runs `fuzz/Cargo.toml` targets for Rust and `Fuzz*` tests for
Go, with seeds (`fuzz/seeds/<target>/`) and a word list (`fuzz/*.dict`) when the repo has them.

- A target that never ran to the end (it did not build, the toolchain is missing) is a **failure**,
  not a clean result.
- Runs are at low priority so a long fuzz does not make the machine unusable.

The targets matter more than the runner. A target that only checks "did not crash" is shallow; one
that checks a promise (decode(encode(x)) == x, nothing secret survives masking, the same result
however the input is chunked) finds logic bugs. The README and the site say how to write those.

## One report shape

Every layer reports the same thing: layer, severity, rule, where, a message, evidence (the code
line, the command that reproduces it, the line that panicked) and a fingerprint. From that:

- **text** for people;
- **JSON** for scripts;
- **SARIF 2.1.0** for code-scanning dashboards. Findings with a file get a location; API and fuzz
  findings carry their evidence in the message.

Exit status is `0` nothing found, `1` findings, `2` could not run. "Could not run" is never
reported as "nothing found".

## The repo being scanned is not trusted

bughunt is pointed at code its user did not write. So:

- `bughunt.toml` in a repo can only add patterns that leave findings out, name a baseline and set
  fuzz seconds. A misspelt key is an error. What it leaves out is counted.
- The baseline it names must be a plain path inside the repo and not a link, because
  `--update-baseline` writes to it.
- A `--ref` that starts with `-` is refused, so it cannot become an option to git.
- Outside tools are run with argument lists, never through a shell.
- `fuzz` is the exception by nature: it builds and runs the repo's code. Use it only on code you
  would run the tests of.

## What it does not do yet

- An AI pentest agent, and tests for AI features (prompt injection). Both need a model key and a
  budget, so they will be opt-in.
- Fuzz runners for Node, Python, Ruby and C.
- Windows. It uses `nice` and `tar` and is tested on macOS and Linux.
