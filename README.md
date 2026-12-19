<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/banner-dark.svg">
  <img alt="ghgate: Run gh, git and github-mcp for your AI agents through one proxy that caches and revalidates GitHub reads and keeps the real tokens away from the agents." src=".github/readme/banner-light.svg" width="100%">
</picture>

<p>
  <a href="https://github.com/Egoushka/ghgate/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Egoushka/ghgate/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-5f5a51"></a>
</p>

Run gh, git and github-mcp for your AI agents through one proxy that caches and revalidates GitHub reads and keeps the real tokens away from the agents.

<!-- readme:status:start -->
**Active**. I work on it this month.
<!-- readme:status:end -->

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/demo-dark.svg">
  <img alt="Terminal recording: gh through ghgate: miss, revalidated, refused" src=".github/readme/demo-light.svg">
</picture>

<sub>One real run, quoted from <a href="docs/demo.md">docs/demo.md</a>: the first read reaches GitHub, the second is served after an ETag check, and a client token without write access is refused.</sub>

## Why

Every token of one GitHub user shares one 5,000 calls/h REST bucket. A fleet of agents using `gh`, `git` and github-mcp empties it quickly. Measured 2026-11-18: one default `gh run watch` spent ~80 calls/min (SPEC.md lines 7-8). The only GitHub traffic that does not draw on the bucket: a `304 Not Modified` answer to a conditional request (measured free, 2026-10-29), a GitHub App installation token (which has its own bucket), git transport, and webhooks (SPEC.md lines 8-12).

ghgate turns as many reads as it can into the first two. Agents keep using unmodified `gh`, `git` and github-mcp.

## Who uses it

| Person | Job | Command |
|---|---|---|
| Agent developer | Run agents that read GitHub without burning the user's rate limit | `gh api repos/owner/repo` through ghgate proxy |
| CI maintainer | Cache GitHub API calls across jobs | Configure git/gh to use ghgate proxy |
| Platform operator | Isolate agents from real credentials | Deploy ghgate, give agents client tokens |

## Quickstart

You need Go 1.27 or newer (the `go` line in [go.mod](go.mod)) and `git`. This builds ghgate, starts it with one
read-only client and a placeholder credential, and checks that it is up; it makes no request to GitHub and needs no
account.

```sh
git clone --depth 1 https://github.com/Egoushka/ghgate && cd ghgate
go build -o ghgate ./cmd/ghgate
TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
cat > ghgate.json <<JSON
{
  "listen": "127.0.0.1:8899",
  "admin": "127.0.0.1:8898",
  "state_dir": "state",
  "clients": [{"name": "agent", "token_sha256": "$(printf %s "$TOKEN" | ./ghgate hash-token)", "can_write": false}],
  "read": {"pat_env": "GHGATE_PAT"}
}
JSON
export GHGATE_PAT=placeholder-not-a-real-token
./ghgate serve --config ghgate.json > serve.log 2>&1 &
until ./ghgate healthcheck --config ghgate.json 2>/dev/null; do sleep 0.2; done
./ghgate ca --config ghgate.json > ca.pem
curl -s http://127.0.0.1:8898/stats
kill %1
```

The last call prints the empty statistics (`{"cache":{...},"clients":{},"credentials":{}}`): nothing has been asked of it yet.

### Send a first request through it

This part needs a GitHub token (a personal access token, or a GitHub App) and the `gh` CLI, so it is not part of the
checked quickstart. Put the token in `GHGATE_PAT` before `ghgate serve`, then point `gh` at the proxy with the client
token from above:

```text
cat /etc/ssl/certs/ca-certificates.crt ca.pem > bundle.pem
export HTTPS_PROXY="http://x:$TOKEN@127.0.0.1:8899" SSL_CERT_FILE=bundle.pem GH_TOKEN="$TOKEN"
gh api repos/cli/cli --include | grep -iE '^HTTP|^x-ghgate-cache'    # X-Ghgate-Cache: miss
gh api repos/cli/cli --include | grep -iE '^HTTP|^x-ghgate-cache'    # X-Ghgate-Cache: revalidated
```

`/etc/ssl/certs/ca-certificates.crt` is the system CA bundle on Debian and Ubuntu; use your system's. The same commands are
in [scripts/demo.sh](scripts/demo.sh). The [Quickstart guide](docs/guide/quickstart.md) has the full walk-through.
## What it does

- **Caches and coalesces reads.** The same read from several agents goes to GitHub once.
- **Checks every cache hit.** A hit is revalidated with the ETag; GitHub does not count a `304` against the rate limit.
  A copy is served stale only when GitHub cannot answer, and is marked with its age.
- **Splits credentials.** Reads can use a GitHub App's own rate-limit bucket; writes use yours (a PAT or another App).
- **Keeps the real tokens away from agents.** A client token is checked against the SHA-256 in the config and replaced
  upstream. The client's own `Authorization` is never forwarded.
- **Scopes a client.** Read-only or write; optionally limited to some repositories and permissions, with short-lived
  installation tokens for programs that cannot use a proxy (broker mode, below).
- **Refuses repository delete and transfer** for every client and credential.
- **Counts calls per client** on `GET /stats`; logs are one JSON line per request and never hold tokens, query strings or bodies.

## Measured claims

| Claim | Command or file | Last run | Reproduced |
|---|---|---|---|
| One `gh run watch` spends ~80 calls/min | SPEC.md lines 7-8 | 2026-11-18 | not reproduced today |
| `304 Not Modified` is free against rate limit | SPEC.md line 9 | 2026-10-29 | not reproduced today |
| Measurable bet: one hour of normal agent work through ghgate moves user's `core.used` by under 300 calls, against ~1,800 without it | SPEC.md lines 27-28 | 2026-11-18 | not reproduced today |
| Cache hit revalidation: second identical GET sends `If-None-Match`, upstream answers 304, client receives 200 with `X-Ghgate-Cache: revalidated` | AC1 in SPEC.md | acceptance test | not reproduced today |
| 50 concurrent identical GETs make 1 upstream request | AC2 in SPEC.md | acceptance test | not reproduced today |

See [docs/claims.md](docs/claims.md) for the full list and how to reproduce each claim.

## What it does not do

- It is not a general HTTPS proxy: it intercepts `api.github.com` and `github.com` by default; tunnelling other hosts is off unless you set `tunnel_others` (SPEC.md line 40).
- The admin listener has no authentication: keep it on a private network (SPEC.md line 42).
- No disk cache, no per-client budgets, no webhook-fed state, no dashboard (SPEC.md lines 164-170).
- It cannot give an agent more access than the credentials you give ghgate (SPEC.md line 92).
- Read-only clients get git upload-pack on `github.com` only; no LFS batch, no archive or raw downloads, no web pages (SPEC.md lines 145-146).

## How it works

Reads (`GET`, and GraphQL documents without a `mutation`) use the read credential and are cached. Everything else uses the write credential and needs `can_write`. A write drops the cached entries of the repo it touched. Below `floor` remaining calls, reads get `429` with `Retry-After`. `GET /stats`, `GET /healthz` and `GET /ca.pem` are on the admin listener. Logs are one JSON line per request and never hold tokens, query strings or bodies (SPEC.md lines 96-99).

Each intercepted host has its own CA with x509 name constraints: it can sign for that exact host only (SPEC.md lines 36-37).

## Status

Released: v1.0.0 (2026-12-16, CHANGELOG.md).

## Help and feedback

- **Guide:** [Quickstart](docs/guide/quickstart.md) · [Connect gh, git and github-mcp](docs/guide/clients.md) · [Configuration](docs/guide/configuration.md) · [Broker mode](docs/guide/broker-mode.md) · [How it works](docs/guide/how-it-works.md) · [Troubleshooting](docs/guide/troubleshooting.md)
- **Spec:** [SPEC.md](SPEC.md) · [THREAT-MODEL.md](THREAT-MODEL.md) · [UPGRADING.md](UPGRADING.md)
- **Something broke or surprised you:** [open an issue](https://github.com/Egoushka/ghgate/issues/new/choose). Include the output of `ghgate doctor --config ghgate.json`.
- **A question, or you tried it and have thoughts:** [Discussions](https://github.com/Egoushka/ghgate/discussions).
- **A security problem:** follow [SECURITY.md](.github/SECURITY.md), not a public issue.
- **Contributing:** [CONTRIBUTING.md](.github/CONTRIBUTING.md).

## Licence

[MIT](LICENSE).
