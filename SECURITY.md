# Security policy

## Supported versions

Security fixes go into the latest release. **Do not use 0.2.0 for `bughunt api`**: it sent
write requests on runs that were meant to be read-only (see [CHANGELOG.md](CHANGELOG.md)).

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the repository's **Security** tab and
choose **Report a vulnerability**. Don't open a public issue. You'll get a reply within a week, and
a fix or a plan within 30 days.

These count, and are the ones that matter most:

- a way to make `bughunt api` send requests to a host that is not this machine without
  `--allow-host` naming it;
- a way to make it send anything but GET (REST) or a query (GraphQL) without `--write` or `--full`;
- the login token appearing on a command line, in a log or in a report;
- a scanned repo making `bughunt scan` run a command, write outside the output folder, or leave a
  finding out without it being counted;
- a run that could not do its work ending with exit status 0.

Use made-up data in your report.

## What bughunt does on your machine

So you can judge the impact of a report.

**Always**

- It runs as your own user and never asks for root. It collects no telemetry.
- It writes to `~/.cache/bughunt` (or `--out-dir`, `BUGHUNT_OUT`, `BUGHUNT_RULES`), to the report
  file you name with `--output`, and to the baseline file you name.
- `BUGHUNT_TOKEN` is taken out of the environment when bughunt starts, so no other program it runs
  can read it.

**`scan`**

- Runs Opengrep on the folder you name and reads the result. On the first scan it fetches the rules
  from `github.com/opengrep/opengrep-rules` at one fixed commit.
- The repo cannot switch findings off: comments such as `nosemgrep` and the repo's own ignore file
  are not honoured.
- A repo's `bughunt.toml` can add patterns that leave findings out, and name a baseline. Everything
  left out is counted in the report. The baseline must be a plain file inside the repo.
- `--ref` exports that branch through git into the output folder and leaves your checkout alone.
  **It trusts the repo's git settings like any git command does**: a filter set in the repo's own
  `.git/config` runs. That file does not travel with a clone, so this matters only for a repo you
  received as a copied folder or an archive. Scan such a repo without `--ref`.

**`api`**

- Runs Schemathesis, at one fixed version, through `uvx`, which downloads it on first use.
- **Only this machine.** The address must be `localhost`, `127.0.0.1`, `::1`, `*.localhost` or
  `*.test`, written plainly as `http://name:port/…`. Anything else is refused unless `--allow-host`
  names the host. An address with a login part, escapes or an impossible port is refused outright.
  `*.test` and `*.localhost` are names reserved for local use; where they point is up to your own
  machine's or network's name lookup.
- **Read-only.** Only GET is sent to a REST API, and only queries to a GraphQL API, unless you pass
  `--write` or `--full`. Schemathesis's habit of also trying the methods a path does not list is
  turned off, so no DELETE or POST is sent on a read-only run. gRPC has no reads bughunt can tell
  apart from writes, so a gRPC run needs `--write` or `--full`.
- **`--full`** sends every method, including ones a path does not list, every check and every
  phase. It changes data: use it only against a database you can throw away.
- **Nowhere else.** Proxy settings in the environment are not used for a local address. A
  `schemathesis.toml` lying in the working folder is not read: bughunt always passes its own. A
  description that pulls parts of itself from another host (`$ref: https://…`) is refused. Only
  flags that pace or narrow a run may follow `--`.
- **The token stays private.** It is read from a file or `BUGHUNT_TOKEN` and handed to Schemathesis
  through the environment, never as an argument. The users given with `--peer` are written to a
  file in the output folder that only your account can read, removed when the run ends. If the server echoes it back in an error, it is
  replaced with `[Filtered]` in the report, the log and the saved results.

**`deps`, `secrets`, `infra`**

- `deps` sends the names and versions of the repo's packages (never its code) to the OSV database
  at osv.dev, and resolves indirect packages through deps.dev. With `--offline` it downloads the
  database once and sends nothing.
- `secrets` runs gitleaks on the files and the git history, with secrets redacted before bughunt
  reads them. Nothing leaves the machine.
- `infra` runs trivy, which downloads its checks on first use, and zizmor offline.
- None of them uses the repo's own ignore files or inline "ignore" comments.

**`web`**

- Crawls and attacks the address you give, with the same guard as `api`: this machine only unless
  `--allow-host` names a test host. Templates that could take a site down (`dos`, `intrusive`) are
  never run, and no out-of-band server is used, so nothing about the target goes to a third party.
- It sends real attack payloads to every parameter it finds. Run it only against a site you own.

**`ai`**

- Prompt-injection tests send eight messages to the chat endpoint you name.
- A pentest agent runs on your own AI tool and uses your subscription. It is given the repo to read
  and one command, `bughunt probe`, which keeps to the address you gave, sends only GET, HEAD and
  OPTIONS unless `--write`, and records every request. Its login tokens sit in a file outside the
  repo, readable only by your account and removed when the run ends. What your AI tool's own
  provider sees (the code it reads, the answers it gets) is under your agreement with them.

**`lab`**

- Unpacks a small vulnerable shop into the output folder and runs it on a free port on this machine
  only, for the length of the run.

**`fuzz` and `audit`**

- **They build and run code from the repo you name**: its fuzz targets, and any command its
  `bughunt.toml` gives under `[[fuzz.target]]`. Use them only on code you would run the tests of.
  To look at code you do not trust, use `scan`.
- Some fuzzers keep their files in the repo, as they do when you run them by hand: cargo-fuzz in
  `fuzz/corpus` and `fuzz/artifacts`, Go in `testdata/fuzz`, and a compiled TypeScript target under
  `node_modules/.cache/bughunt`. Everything else goes to the output folder.

**`install.sh`**

- Downloads a release from GitHub and compares its SHA-256 with the published one before
  installing. The checksum comes from the same place as the download, so it catches a damaged or
  swapped file, not a compromised release.

## The tools bughunt runs

Opengrep, Schemathesis and the fuzzers are separate projects under their own licences; bughunt runs
them and includes none of them. A vulnerability in one of them belongs with that project; tell us
too if bughunt's way of calling it makes things worse.
