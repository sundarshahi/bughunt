# Changelog

## 0.5.0 — 2026-12-01

### Which hosts a domain has

- **`bughunt recon DOMAIN`** lists the host names in the certificates issued for a domain, from
  the public certificate logs (crt.sh, else Cert Spotter), and looks each one up by name: which
  answer today, which no longer resolve, and which publish an address inside a private network.
  It is how a forgotten test site or an old server is found.
- Nothing is sent to the hosts themselves. A host found this way is tested only once a scope file
  names it; with `--scope`, the hosts already in it are marked.
- It says when a certificate for every name under the domain exists, because a host served under
  one does not appear in the logs.

### The pentest agent tests users against each other, and is a layer of `audit`

- **`--peer NAME=TOKEN_FILE`** for `bughunt ai`: two or more users for the agent. It tests whether
  one can reach what belongs to another first, then actions above a user's role, then routes with
  no login, then injection. It knows the users by name only; the tokens never reach it.
- **`bughunt audit --agent TOOL`** (with `--url` or `--web`) runs the agent as one more layer,
  reading the repo being audited, with the same `--peer` users the API layer tests. `--chat PATH`
  adds the prompt-injection tests, `--agent-minutes` sets its time.
- The agent also reports the attacks it tried that the app held against. Each counts only with the
  recorded requests that show it, the same rule as for a finding.
- The lab's agent (`bughunt lab --agent`) now runs as the lab's two customers.
- **`bughunt review REPO`**: your own AI tool reads the code for weaknesses in who may do what.
  Nothing is run and nothing is sent. Each lead must name a file, a line and the text of that
  line; bughunt reads the file itself and drops a lead whose line does not say what it quotes.
  Leads are marked "to verify", are never rated critical, and a secret one points at is not shown.
  `audit --agent` with no running app does the same reading as one more layer, and the pentest
  agent reports such leads for what it read and could not confirm with a request.
- **An agent that sends no request did not run.** Before, a tool that only read the code and
  answered was reported as "0 findings", which reads as clean. Now the layer is marked as not run,
  with the tool's last words, and nothing it claimed is counted.
- The agent's one command is now `bughunt-probe`, a name of its own: an AI tool allows a shell
  command by its name, and the rest of bughunt must stay out of the agent's reach. With Copilot
  CLI the probe was refused outright before this; an extra "deny url" flag also refused every
  shell command, and is gone (what is not allowed is still refused).
- When an AI tool stops with an error, the report shows what it said last.

### Findings you have read

- **`bughunt report --reviewed FILE`**: a file of decisions, each naming findings (by layer, rule,
  place or fingerprint), a verdict (`false-positive`, `not-applicable` or `accepted`) and why. Those
  findings leave the findings and are listed in the report as reviewed, with the reason. A decision
  that matches nothing is an error, so a typo cannot hide a finding.
- A report with a web scan says that the scan was not signed in, and when the API was not attacked.
  One with an API test says when most of the API only refused the requests.

### Live sites you have permission to test

- **`--scope FILE`** for `api`, `web`, `ai` and `audit`: a file that names the hosts, who gave the
  permission, and the last day it holds. A host it names can be attacked though it is not this
  machine; a host it does not name is refused, and so is every host once the day has passed.
- A host in scope is attacked at 10 requests a second (the file can set 1 to 50), and only read
  unless the file has `write = true`. The pace holds for the crawl, the web scan, the API attack
  and the pentest agent.
- Every report made under a scope prints the permission: who, the reference, the hosts, the day.
- The web scan no longer runs the checks that ask some other host about the target (a tenant
  lookup at a login service, logins tried against outside services): about a thousand of the
  scanner's templates. Found on the first live run, where one such lookup left the scope.

### A report to hand to someone else

- The written report (`markdown`, `html`) is laid out as a penetration test report: executive
  summary, scope and method with the limits of the testing, how findings are rated, findings at a
  glance and in detail, coverage against the OWASP Top 10:2025, and a fix plan.
- Flags of one kind of weakness are one numbered finding (BH-001) with every place it is in: the
  lab's 75 flags read as 29 findings. Each has its CWE, its OWASP category (by OWASP's own CWE
  mapping), its CVSS score where one is published, and the usual fix where its rule suggests none.
- Each finding says how far it was proved: reproduced against the running app, present in the repo,
  or to verify (found by reading the code). A code flag is never worded as a confirmed vulnerability.
- **`bughunt report`** makes the report from saved JSON reports, from one run or several, with the
  client, the author, a classification and a version on the cover. It runs nothing again.
- **`--format pdf`**: the report on paper, with a cover, the classification and page numbers on
  every page. A browser already installed prints it (Chrome, Chromium or Edge).
- Without `--format`, the `--output` file's name says the format (`report.pdf`, `report.json`).
- A written report no longer carries the tester's home folder in its paths.

### Fewer false alarms from reading the code

- A flag's severity now comes from how likely the rule says it is to be exploitable and how much
  harm it would do (the OWASP risk matrix), not from the rule's own "error" label, and is high only
  when the rule's author is confident it is rarely wrong. An md5 used for a cache key was rated high
  before. On three of our own repos: 774 flags to 335, and 151 "high" to 8.
- Flags rated low are left out of the short list and counted (`--broad` shows them). Nothing with
  high impact is rated low: the lab's planted SQL injection and `eval` are still reported.
- Rules that are not about security (a Dockerfile with two `ENTRYPOINT` lines in different build
  stages) are left out like style rules.

### Reports say what they did not cover

- A single layer (`bughunt scan`) says it is not a full check and names `bughunt audit`.
- `audit` lists every layer that did not run, with its reason, beside the result, and says when the
  running app was not attacked.

## 0.4.0 — 2026-11-28

### New layers

- **`bughunt deps`**: packages with published vulnerabilities (osv-scanner, the OSV database), one
  finding per package, rated by its worst CVE, with the version that fixes all of them. `--offline`
  checks against a downloaded copy, so no package name leaves the machine.
- **`bughunt secrets`**: keys, passwords and tokens in the files and in the whole git history
  (gitleaks). A secret is never shown. One only in the history is reported apart, with its commit.
- **`bughunt infra`**: containers, Kubernetes and cloud templates (trivy) and CI workflows (zizmor).
- **`bughunt web`**: crawls a running web app (katana), then checks the site and every parameter it
  found (nuclei): SQL injection, XSS, command injection, exposed files, CORS, cookie flags, security
  headers, and TLS on https. Many raw matches are grouped into findings that say one thing each.
- **`bughunt ai`**: prompt-injection tests for an app's AI features, and a pentest agent on the
  user's own AI tool (Claude Code, Codex, Gemini CLI, Copilot CLI), confined to `bughunt probe`.
- **`bughunt lab`**: a shop vulnerable on purpose, built in, attacked by every layer and scored
  against an answer key of 21 planted holes. Found 21 of 21; CI requires that on every change.
- `audit` runs the packages, secrets and infrastructure layers by default, and the web layer with `--web`.

### In a terminal

- **`bughunt` with no command** says what can run in the folder (the engines found, the agent
  found) and offers what to do: check everything, check with a running web app, open the last
  report, try the lab, set up what is missing. Every choice is a command.
- **`audit` and `lab` show the run as it happens**: each layer, its time, and what has been found so
  far. `v` reads the findings so far, `s` skips the running layer, `ctrl-c` stops and keeps what
  ran. A skipped or stopped layer is reported as not run, never as clean, and the exit status says so.
- **A summary when the run ends**: overall risk, most serious findings, what was not covered, and
  `report.html` and `report.json` saved next to the logs, with the command for a retest.
- **`bughunt view report.json`**: every finding, most serious first, with its evidence, fix and
  references. Filter by level (`0`–`4`), search (`/`), copy the command that reproduces it (`c`).
- The lab ends on its score: each planted hole found, missed or not tested.
- Only when a person is watching: in a pipe, a file, CI or with `--plain`, the plain report as
  before. The terminal's own colours, so light and dark themes both work; `NO_COLOR` is obeyed.

### Reports

- Four severities: critical, high, medium, low. Package findings are rated by CVSS.
- Markdown and HTML are pentest reports: summary with the overall risk, scope and method, findings
  most serious first, what was fixed, and what was not covered.
- `--compare earlier.json` makes any run a retest: each finding is marked new or still open, and
  what the earlier report had that this run did not find is listed as fixed. A finding from a layer
  that did not run this time is never called fixed.

### Safety

- None of the new engines lets a scanned repo switch findings off: their own ignore files and inline
  comments are not used.
- A secret found by reading the code is masked in the report (0.3.0 printed it).
- gitleaks can report "not a git repository" and exit 0; bughunt treats that as "did not run".

### Other

- Needs Rust 1.88 or newer to build from source (was 1.85), for quick-xml 0.42 and ratatui 0.30.
- Dependencies updated: quick-xml 0.42, toml 1.2, clap 4.6.10. New: ratatui 0.30, for the screens.
- Fetching the scanner's rules no longer prints git's output on the terminal.

## 0.3.0 — 2026-11-28

### Security: upgrade from 0.2.0

Found by an independent review of 0.2.0 and by running bughunt on itself.

- **`api` sent write requests on read-only runs.** Schemathesis also tries the methods a path does
  not list, so DELETE, POST, PUT and PATCH were sent, with the login token, without `--write`.
  That probing is now off unless `--write` is given. If you ran `bughunt api` 0.2.0 against a
  database you care about, check it.
- **A proxy variable could carry every request, and the token, to another host.** Proxy settings
  are no longer used for a local address.
- **A `schemathesis.toml` in the working folder was obeyed** when no token was given: it can load
  code and redirect requests. bughunt now always passes its own settings file.
- **Flags after `--` could change the address or the methods.** Only flags that pace or narrow a
  run are passed on now.
- **A description could fetch part of itself from another host** (`$ref: https://…`). Refused.
- **A token the server echoed back appeared in the report and logs.** It is filtered everywhere.
- **The host check accepted `http://[::1]example.com/` and `http://[127.0.0.1]`** as this machine
  (found by bughunt's own fuzz target). An address must now have one plain shape; a login part,
  escapes, text after a bracket or an impossible port is refused.
- **A scanned repo could hide findings without being counted**: with a `nosemgrep` comment, with
  its own ignore file, or with `export-ignore` when scanning a branch. None of the three works now.
- **`BUGHUNT_TOKEN` was visible to every program bughunt ran**, including a repo's fuzz targets.
  It is taken out of the environment at start.
- **`install.sh` let the checksum file choose which file was checked.** It compares the two hashes
  itself now.
- The release workflow's build jobs can no longer write to the repository.
- `api` left the engine's own cache (`.schemathesis/`) in the folder it was run from. The engine now
  runs in bughunt's output folder.

### "Could not run" was sometimes reported as "nothing found"

- A scanner that failed (a broken rule, out of memory) gave "0 raw flags", exit 0. Now exit 2.
- An API run with the server down gave an empty finding, exit 1; a description with nothing to call
  gave exit 0. Both are exit 2 now, and operations that could not be tested are listed.
- A Go package that did not compile was reported as "no fuzz targets". It is a failure now.
- Exit status 2 now also covers "part of this did not run".

### New

- **`api` attacks REST, GraphQL and gRPC.** GraphQL with `--graphql /path` (the schema is read from the
  server) or a `.graphql` file; gRPC with a `grpc://` address (the server describes itself) or a
  descriptor set. Streaming gRPC calls and WebSockets are not tested.
- **`api --full`**: every method the description lists, probes with the ones it does not (QUERY,
  OPTIONS, TRACE and the rest), every check, and every phase including multi-step sequences such as
  create, read, delete. It changes data, so it is for a throwaway database only.
- **`api --peer alice=a.token --peer bob=b.token`**: checks that no user can read another user's
  records (OWASP API1). It repeats only reads, so it works on read-only runs too.
- Every kind of failure the engine reports is named, ranked and explained: server errors, missing
  login checks, another user's data, deleted records still readable, invalid input accepted, slow
  answers, wrong answers to undeclared methods, answers that break the description.
- Read-only means queries only for GraphQL. gRPC cannot tell a read from a write, so it needs
  `--write` or `--full`.
- **Fuzz runners for Python (Atheris), JavaScript and TypeScript (Jazzer.js), Ruby (Ruzzy), Java
  (Jazzer), C and C++ (libFuzzer) and PHP (PHP-Fuzzer)**, beside Rust and Go. A repo with targets
  in several languages has all of them run.
- **Any other fuzzer through `[[fuzz.target]]`** in `bughunt.toml`, including AFL++ (`engine = "afl"`).
- **`bughunt audit <repo>`**: every layer that can run, as one report.
- **Written reports**: `--format markdown` for a pull request or job summary, `--format html` for
  one self-contained page.
- **Fix advice and weakness ids** (CWE, OWASP) on findings, in every format.
- `scan --broad`, and a separate count for broad security rules. 0.2.0 counted them as "style".
- A fuzz finding says how to replay the failing input.
- SARIF now says what ran, what did not, and what was left out; API and fuzz findings have a
  location, so a code-scanning upload accepts them.
- `fuzz --only`, `fuzz.ignore_paths`, `fuzz.c_flags`, `fuzz.java_classpath`.
- Schemathesis and the scanner's rules are pinned to the versions bughunt was tested with.

### Changed

- JSON reports have `sections` (per layer, with `ran`) in place of `summary`.
- Fingerprints are made with SHA-256, so a baseline from 0.2.0 must be written again.
- Rule names no longer depend on where the rules are kept or where bughunt is run from.
- The lists of routes never called and of controllers that need no login match whole words:
  "sso" no longer hides `/lessons`, and "auth" no longer switches the login check off for `/authors`.
- `fuzz <repo> --seconds 0` is refused (to libFuzzer it means "forever").

### How it is tested

- Every language's runner is proven in CI against its real fuzzer on an example with one sound
  target and one planted bug (`examples/`, `tests/e2e.sh`).
- bughunt has fuzz targets for its own parsers and report writer (`fuzz/`), and runs on itself.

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
