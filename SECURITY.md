# Security policy

## Supported versions

Security fixes go into the latest release.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the repository's **Security** tab and
choose **Report a vulnerability**. Don't open a public issue. You'll get a reply within a week, and
a fix or a plan within 30 days.

These count, and are the ones that matter most:

- a way to make `bughunt api` send requests to a host that is not this machine without
  `--allow-host` naming it;
- a way to make it send anything but GET without `--write`;
- the login token appearing on a command line, in a log or in a report;
- a repo's `bughunt.toml` or file names causing a command to run, or a file to be written outside
  the output folder.

Use made-up data in your report.

## What bughunt can do on your machine

So you can judge the impact of a report:

- It runs as your own user and never asks for root. It collects no telemetry.
- `scan` runs Opengrep on the folder you name and reads the result. With `--ref` it exports that
  branch into the output folder and leaves your checkout alone. On the first scan it clones the
  rules from `github.com/opengrep/opengrep-rules`.
- `api` runs Schemathesis (through `uvx`, which downloads it on first use) against the address you
  give. It refuses any host but `localhost`, `127.0.0.1`, `::1`, `*.localhost` and `*.test` unless
  you name one with `--allow-host`. It sends only GET unless you pass `--write`. The token is read
  from a file or `BUGHUNT_TOKEN` and handed over through the environment.
- `fuzz` builds and runs code from the repo you name: its fuzz targets. Only run it on code you
  trust as much as you would to run its tests.
- It writes to `~/.cache/bughunt` (or `--out-dir`, `BUGHUNT_OUT`, `BUGHUNT_RULES`), to the report
  file you name with `--output`, and to the baseline file you name. Nothing else.
- A repo's `bughunt.toml` can only add patterns that leave findings out, name a baseline file and set
  fuzz seconds. What it leaves out is counted in every report.
- `install.sh` downloads a release from GitHub and checks its SHA-256 checksum before installing it.

## The tools bughunt runs

Opengrep, Schemathesis, cargo-fuzz and Go are separate projects. A vulnerability in one of them
belongs with that project; tell us too if bughunt's way of calling it makes things worse.
