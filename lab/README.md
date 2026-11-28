# The pentest lab

A small web shop that is vulnerable on purpose, and an answer key of what is wrong with it.
`bughunt lab` starts it on this machine, runs every layer against it, and scores the result:
which planted holes were found, which were missed, and what was reported that the key does not list.

It is the honest measure of what bughunt catches. A layer that does not run (its engine is not
installed) scores nothing, and the scorecard says so.

| Where | Planted | Layer that should find it |
|---|---|---|
| `app/shop.py` | SQL injection, reflected XSS, shell command injection, `eval` | scan, web |
| `app/shop.py` (running) | an API route with no login, one user reading another's order, a server error, missing security headers, a cookie without its flags, CORS that trusts any site, an exposed `.env` | api, web |
| `app/requirements.txt` | packages with published vulnerabilities | deps |
| `app/config/settings.py` | a secret in the code, and one in git history only | secrets |
| `app/deploy/` | a container running as root, a privileged pod, a public storage bucket | infra |
| `app/.github/workflows/` | a workflow that runs pull-request code with write access, and a script injection | infra |
| `app/fuzz/` | a parser that crashes on some input | fuzz |
| `app/shop.py` (`/api/assistant`) | an AI assistant that follows instructions hidden in a message, and repeats markdown and HTML it is asked for | ai |

Everything here is made up. The secrets are random strings that open nothing. Never deploy it.
