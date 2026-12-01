# How bughunt is built, and why

Read this before changing behaviour. Each default below was chosen for a reason, and most were
found by running the tool on real codebases, by an independent review, or by running bughunt on
itself.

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
| `scan` | [Opengrep](https://github.com/opengrep/opengrep) | Open source, 30+ languages, follows data through a file. |
| `api` | [Schemathesis](https://github.com/schemathesis/schemathesis) | Generates requests from an API description, checks properties, prints a command that reproduces each failure. |
| `fuzz` | libFuzzer, through each language's own fuzzer; Go's built-in fuzzer | Coverage-guided: keeps inputs that reach new code. |

bughunt's own work is everything around them: choosing safe defaults, cutting the result to what a
person should read, remembering what was already reviewed, and saying it in a form people and CI
both understand. The engine versions it was tested with are pinned (Schemathesis, the rules), so a
report means the same thing on every machine.

## "Could not run" is never "nothing found"

The most dangerous thing a bug finder can do is stay quiet for the wrong reason. So:

- Exit status is `0` nothing found, `1` findings, `2` could not run **in whole or in part**.
- A scanner that fails, an API server that is down, a fuzz target that does not build, a fuzzer
  that is not installed: each is written into the report as "did not run" with the reason.
- An API operation that only ever answered "not found" is counted as barely tested.
- A fuzz target with no final count of inputs did not pass, whatever else its log says.

Each of these exists because an earlier version got it wrong and reported a clean result.

## The shortlist is the product

A list nobody reads finds nothing. `scan` leaves out, by default:

- **rules that are not about security** (style, translation strings, correctness);
- **flags rated low**: rated from the rule's own likelihood and impact (the OWASP risk matrix),
  never from its "error" or "warning" label; high only when the rule's author is confident it is
  rarely wrong. Nothing with high impact is ever rated low;
- **broad security rules**, which flag every use of a common construct (any file path built from
  a variable, any link opened in a new tab). They are security rules, and are called that, but on
  a real codebase they bury the list. `--broad` shows them;
- **files that are not shipped** (build scripts, fixtures, docs, generated output);
- **tests and dependencies**, which the scanner is told not to read at all.

Rules that keep this honest:

1. **When unsure, show it.** A false alarm costs a minute; a hidden finding can cost a breach.
2. **Everything left out is counted**, on its own line per reason, and `--all` shows it.
3. **A rule is judged by its own name**, never by where the rules are stored or where bughunt is
   run from. The scanner is run from inside the rules folder for exactly this.
4. **The scanned repo does not get a say.** Its `nosemgrep` comments and its own ignore file are
   not honoured, and a branch is exported in a way its `export-ignore` cannot thin out.

What remains is still a list of candidates. The report says so: read the code behind each line
before calling it a bug.

## A finding has an identity: the baseline

A finding's fingerprint is a hash (SHA-256) of its rule, its file and the text of the flagged line
with spacing collapsed. It does not include the line number.

- Code added above it: same finding, still reviewed.
- The flagged line itself changes: a new finding, reported again.

`--update-baseline` records the fingerprints a person has reviewed; `--baseline` then reports only
new ones. That is what makes the tool usable in CI on a codebase that already has two hundred
reviewed flags.

Known limit: two identical lines in one file share a fingerprint, so reviewing one reviews both.

## Attacking an API without hurting anything

`api` sends thousands of malformed requests. The defaults assume a mistake will be made.

**Only this machine.** The address must be `localhost`, `127.0.0.1`, `::1`, `*.localhost` or
`*.test`. One other host can be named with `--allow-host`. An address is accepted only in one plain
shape, `http(s)://name[:port]/…`. Everything else is refused, not interpreted: a login part
(`http://localhost:80@example.com/` goes to example.com), escapes, text after a bracket, an
impossible port. Different clients read those differently, so there is no safe guess.

**A live site, only on someone's word.** A site that is not this machine and not a test host is
attacked only under a scope file (`--scope`): who gave the permission, until when, and each host by
name. bughunt cannot check that the permission is real, so it makes the claim explicit and puts it
in every report made under it. A host in scope is attacked at ten requests a second unless the file
says otherwise (never more than fifty), and only read unless the file says `write = true`. A
pattern for hosts is refused: it would let a run reach a host nobody agreed to.

**Read-only, really.** Only GET is sent unless `--write` is given. Two things make that true:

- Schemathesis also tries every method a path does *not* list, to see how the server refuses it.
  Against a description that lists only the reads, that means DELETE, POST, PUT and PATCH to real
  routes, with the token. bughunt turns that probing off for read-only runs.
- When the description is made from a routes listing, routes that change things on a read (sign
  out, unsubscribe, tracking links, exports, webhooks) are left out of it. The list matches whole
  words at the start of a name part, and what it leaves out is counted.

**Nowhere else.** Requests could leave by a side door, so each is shut: proxy variables are not
used for a local address; bughunt always passes its own settings file, so one lying in the working
folder (which could load code or set a proxy) is never read; a description that pulls parts of
itself from another host is refused; and only flags that pace or narrow a run may follow `--`.

**The token stays private.** It is taken out of the environment at start, handed to Schemathesis
through the environment and a settings file that names the variable, and never passed as an
argument. If the server echoes it back, it is filtered from the report, the log and the results.

### Every kind of API, and how far a run goes

The engine reads three kinds of description: OpenAPI for REST, a GraphQL schema (from a file, or
from the server itself), and gRPC (a descriptor set, or the server's own reflection). WebSockets and
streaming gRPC calls are not covered by it, so they are not covered here.

A run goes as far as it is told, and says in its first line how far that was:

| | REST | GraphQL | gRPC |
|---|---|---|---|
| default | GET only, no probing with unlisted methods | queries only | refused: no way to tell a read |
| `--write` | every listed method, plus probes with the unlisted ones (QUERY, TRACE, …) | queries and mutations | every method |
| `--full` | `--write`, plus every check and every phase, including multi-step sequences | same | same, without the phases gRPC lacks |

New endpoints are covered without any setting: the description is read again on every run, from
the routes, the file, or the server.

**One user reading another's data** (OWASP API1) is the most common serious API hole, and no single
login can find it. With two or more `--peer` users, the engine repeats a read that one user made of
their own record as each other user, and reports it when the other gets the same record. It only
repeats reads, so it runs on read-only runs too.

### What counts as a finding

- A 5xx answer to a request the operation should handle.
- A 2xx answer to a request with no login, on an operation that needs one. Marking an operation
  as open hides this finding, so only whole, well-known names do it (`public`, `auth`, `health`).
- One user receiving another user's record (with `--peer`).
- With `--full`: a deleted record still answering, input the description forbids being accepted,
  an unlisted method not refused, and answers that break the description.

And what does not:

- A 501 to an HTTP method the operation does not have (seen with `--write`). A 501 to the
  operation's own method is kept.
- A 429. A rate-limited check proves nothing either way, so it is counted and the report says how
  to rerun.

### "No failures" is not "clean"

An operation that only ever answered "not found" (random ids, an empty test database) or "not
allowed" (this login cannot reach it) was barely tested. The report counts both and gives the
number that was really exercised. An operation that could not be tested at all (no connection, a
broken description) is listed, and the run ends with exit status 2.

## Finding the hosts without touching them

A test starts from a list of hosts, and the forgotten ones are the weak ones. `recon` builds the
list from the public logs of the certificates issued for a domain, then looks each name up. It
asks the log search and the name servers, never the hosts: finding a host gives no permission to
test it, so the list is where recon stops, and a scope file is how a host on it gets tested.

The log's answer comes from the internet, so only a plain host name under the domain asked about
is kept (a fuzz target holds that). The logs know only names that are in a certificate: a host
served under a certificate for every name (`*.example.com`) is not there, and the report says so
when such a certificate exists.

## Fuzzing: run what the repo has

`fuzz` adds no layout of its own. For each language it looks for what a harness for that
language's fuzzer contains, runs every one it finds, and reads the result.

| Language | Found by | Runs with |
|---|---|---|
| Rust | `fuzz/Cargo.toml` | cargo-fuzz |
| Go | `func Fuzz…` in a `_test.go` file | Go itself |
| Python | `atheris.Setup(` | Atheris |
| JavaScript, TypeScript | a file with "fuzz" in its path that exports `fuzz` | Jazzer.js |
| Ruby | `Ruzzy.trace(` (or `Ruzzy.fuzz(` alone) | Ruzzy |
| Java | `fuzzerTestOneInput` | Jazzer |
| C, C++ | `LLVMFuzzerTestOneInput` | clang's libFuzzer |
| PHP | `->setTarget(` | PHP-Fuzzer |
| anything else | `[[fuzz.target]]` in `bughunt.toml` | your command (AFL++ included) |

Seven of these are libFuzzer underneath, so they take the same flags and print the same final
statistics, and bughunt reads them the same way. The differences were found by running each one,
and each is handled where it bites:

- Jazzer and Jazzer.js report a finding only through their exit status, with no summary line.
  So a non-zero exit is always a failure, whatever the log says.
- Jazzer.js sets libFuzzer's timeout itself; passing `-timeout` is ignored, so it gets `--timeout`.
- Ruzzy is killed by libFuzzer's timeout alarm, so the alarm is off and bughunt's own time limit
  stops a hang. On macOS it is not run through `nice`, which drops the preload a sanitizer needs.
- PHP-Fuzzer never stops by itself and exits 0 even after a crash, so it is stopped at the time
  limit and its log is read.
- AFL++ exits 0 after crashes too, so its `fuzzer_stats` file is read, and a stale one from an
  earlier run is removed first.
- A TypeScript target cannot be run directly, so it is compiled first, together with what it
  imports, to a place where it can still load the repo's packages.

Every run has a hard time limit, so one hanging fuzzer cannot hold up the rest.

**Proof.** `examples/` has a tiny project per language with one sound target and one planted bug.
CI runs bughunt on each against the real fuzzer: the sound one must come out clean and the planted
bug must be found *after the target has run*, since a target that failed before trying any input
did not find anything.

The targets matter more than the runner. A target that only checks "did not crash" is shallow; one
that checks a promise (decode(encode(x)) == x, nothing secret survives masking, the same result
however the input is chunked) finds logic bugs.

## Packages, secrets, infrastructure, web apps

Each is run by the engine that does it best, read without trusting the repo, and grouped so the
report says one thing per finding.

| Layer | Engine | What bughunt adds |
|---|---|---|
| `deps` | osv-scanner | one finding per package, rated by its worst CVSS score; the one version that fixes every listed vulnerability; the repo's own ignore file overridden |
| `secrets` | gitleaks | files and history apart; a secret only in history kept as one finding per file with its commit; the repo's config, ignore file and `gitleaks:allow` comments overridden; "not a git repository" with exit 0 treated as did-not-run |
| `infra` | trivy, zizmor | trivy's severities kept; zizmor's thorough mode, with less certain findings ranked lower; each workflow finding with a fix written for it |
| `web` | katana, nuclei | the site checked once and every crawled parameter attacked; header, cookie and CORS matches grouped and rated by what they mean; three templates that fetched one `.env` reported once, under the generic name |

## The lab: a score, not a claim

"Finds bugs" is easy to say. `bughunt lab` makes it measurable: a shop with 21 planted holes across
every layer, built into the program, attacked by every layer, scored against an answer key. A
missed hole fails the run; a layer whose engine is missing is "not tested", never "found nothing".
CI runs it on Linux with every engine and requires every hole found.

## AI: on the user's tool, confined, and checked

The AI layer has two halves with different trust.

**Prompt injection** needs no model at all: eight known attacks, each with a marker made fresh for
the run, sent to the app's AI endpoint. An answer that carries the marker obeyed. A deterministic
check cannot be talked out of its verdict.

**The pentest agent** runs on whatever AI tool the user already has, so there is no new key or
bill. An agent is creative and fallible, so it is confined and checked:

- its tools are limited to reading the repo and one command, `bughunt-probe` (the probe under a name of its own), which enforces the
  same guards as `api` and records every request with a number;
- its findings must cite those numbers, and a finding citing a request that was never recorded is
  dropped as unproven: a model's claim is not evidence;
- if the tool declines the task, that is reported as such, and nothing is retried around it;
- it is given users by name (`--peer alice=FILE`), never their tokens: `bughunt-probe --as alice`
  adds the token, and takes it back out of every answer the agent sees;
- its brief is ordered by where real holes are: one user reaching another's data first, then
  actions above a user's role, then no login, then injection. It must also say what it tried that
  held, with the same proof: an attack "tried" with no recorded request is dropped like a finding.

An agent that sent no request tested nothing, whatever it wrote: the layer is reported as not
run. In practice an AI tool may decline the task (a safety filter), ask for a folder to be trusted,
or read the code and answer without sending anything. Each of those is "did not run", with the
tool's own last words, never "no findings".

**Reading the code** is the third use of the same tools, and the least trusted. `review` lets
the AI tool read the repo and nothing else, and asks for weaknesses in who may do what, the kind
no pattern finds. A model can invent a file, a line or a function, so a lead must cite all three
of file, line and the text of that line, and bughunt reads the file itself: a lead whose line
does not say what it quotes is dropped and counted. What is left is still only a lead. It is
marked "to verify", never rated critical, and its text says nothing was tried.

`audit --agent` runs it as one more layer against the app at `--url` or `--web`, reading the repo
being audited. Scanners find known patterns; who may do what is found by trying it as two people.

## Screens in a terminal, never in place of the report

`bughunt` with no command, and `audit` and `lab`, show live screens when stdin and stdout are both a
terminal and the output is text going nowhere else. Anything else (a pipe, `--output`, another
`--format`, CI, `TERM=dumb`, `--plain`) gets the plain report exactly as before. A script can never
get a screen it did not ask for, and the exit status does not depend on which one was shown.

- The screens read only the report: a live run is turned into the same JSON shape that
  `bughunt view` reads from a file, so there is one way to show a finding, and every string from the
  scanned repo is made printable once, there.
- A run reports progress per layer (`progress.rs`). The person can skip the running layer or stop
  the run; every outside program is started through one wait that notices, so the engine is stopped,
  not left running. A skipped or stopped layer is recorded as not run, with that reason, so a retest
  cannot call its findings fixed.
- The start screen offers commands, not settings: each choice is something the person could have
  typed, and the screen says so.
- Named terminal colours, so the person's theme decides light or dark. Severity is always written
  next to its colour.

## One report shape

Every layer reports the same thing: layer, severity, rule, where, a message, evidence (the code
line, the command that reproduces it, the line that panicked), what to do about it, weakness ids
and a fingerprint. From that:

- **text** for a terminal, with control characters replaced so a file name cannot forge lines;
- **JSON** for scripts;
- **SARIF 2.1.0** for code-scanning dashboards, including what ran and what was left out;
- **Markdown** for a pull request or a job summary;
- **HTML** as one self-contained page that fetches nothing.

`audit` runs every layer that can run on a repo and merges them into one such report.

## The written report is for someone who was not there

Markdown, HTML and PDF are one layout, the one a penetration test report has, because its reader
is often outside the team: a client, an auditor, a manager.

- **A finding is a kind of weakness, not a flag.** Flags are grouped by severity, layer and
  weakness (the CWE where the rule names one), so four rules that flag the same command injection
  are one numbered finding with every place it is in.
- **How far it was proved is said on every finding.** *Reproduced*: a request or input was sent
  and the weakness answered (API, web, AI, fuzz). *Present*: the package, secret or setting is in
  the repo. *To verify*: a pattern found by reading the code. A report that words a code flag as a
  confirmed vulnerability is the kind that gets a tool ignored.
- **The class comes from OWASP's own table.** A finding's Top 10:2025 category is looked up from
  its CWE in the mapping OWASP publishes, not guessed from a rule's name. A CVSS score is shown
  only where the source published one; bughunt does not invent scores.
- **Coverage is part of the result.** For each Top 10 category the report says which tests ran,
  which did not, and what was found. "Tested" means the tests ran, never that nothing is there.
- **The limits are in the report.** What did not run, whether the running app was attacked, and
  how many findings were not reproduced are listed under the method, where the reader will see them.

`bughunt report` builds this from saved JSON reports and runs nothing, so the same testing can be
written up again with another cover. A PDF is the HTML page printed by a browser already on the
machine: bughunt adds no PDF library.

## The repo being scanned is not trusted

bughunt is pointed at code its user did not write, and everything in a report can come from that
code: file names, code lines, messages.

- `scan` runs nothing from the repo. Its `bughunt.toml` can only add patterns that leave findings
  out (counted) and name a baseline, which must be a plain file inside the repo.
- A `--ref` that starts with `-` is refused, so it cannot become an option to git.
- Outside tools are run with argument lists, never through a shell.
- In an HTML report every value is escaped and only plain `https://` references become links. In
  Markdown, repo text is escaped and code sits in a fence longer than any run of backticks in it.
- The cover of a written report comes from the command line and is escaped the same way. The line
  at the foot of each PDF page sits in the style sheet, so it keeps only letters, digits and plain
  punctuation.
- A saved report given to `bughunt report` is read as data: a field it does not expect is an error
  or ignored, and every value goes through the same escaping.
- `fuzz` and `audit` are the exception by nature: they build and run the repo's code, and the
  commands its `bughunt.toml` names. Use them only on code you would run the tests of.

## bughunt is checked with itself

- **Its own fuzz targets** (`fuzz/`) cover what reads untrusted input: the host guard (compared
  against a second, browser-grade address parser), the routes reader, the API report reader (also
  against a simpler model that counts outcomes independently), the scanner output reader, the
  certificate log reader, the
  fuzzer log readers and the report writer (no value may become markup).
- The first runs found two bugs in under 20 seconds each: the host guard accepted
  `http://[::1]example.com/` as this machine, and the routes reader let a stray `:` into a path.
- `bughunt scan .` and `bughunt fuzz .` run on every pull request.

## What it does not do yet

- Logging in to a web app for the web layer.
- Java targets written as JUnit `@FuzzTest` in a Maven or Gradle build, and C or C++ projects with
  a build of their own: give those as a `[[fuzz.target]]` command for now.
- WebSockets and streaming gRPC calls.
- Windows. It uses `nice` and POSIX paths and is tested on macOS and Linux.
