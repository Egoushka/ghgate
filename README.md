<picture>
  <source media="(max-width: 600px)" srcset=".github/readme/welcome-phone.svg">
  <img alt="An engineering drawing of a valve. Fifty agents send reads in at the top. Inside, equal questions are asked once and known answers are checked for free, so one call goes on to GitHub. The real token is locked inside the valve; agents hold a pass that only opens what you allow." src=".github/readme/welcome.svg" width="100%">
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

All tokens of one GitHub user share one limit of 5,000 REST calls an hour, and a few agents can empty it: one default `gh run watch` spent about 80 calls a minute (measured 2026-11-18, [SPEC.md](SPEC.md)). Each agent also holds a real token that can do whatever you can.

ghgate sits between the agents and GitHub. Agents keep using unmodified `gh`, `git` and github-mcp.

## What one gate in front of your agents buys

- **Fifty agents can ask the same question for the price of one.** Identical reads sent together share one call to
  GitHub, and a repeat is checked by ETag, which GitHub does not count against the limit. In the run below 50
  simultaneous reads made 1 upstream call.
- **An agent gets a pass, not your token.** The pass is read-only unless you say `can_write`, and no pass can delete or
  transfer a repository through it. Your GitHub token stays in the ghgate process.
- **Give one agent only the repositories it works on.** With a GitHub App as the write credential, `repos` and `perms`
  limit a client, and `POST /v1/token` mints a one-hour token for a job that cannot use a proxy
  ([broker mode](docs/guide/broker-mode.md)).
- **Agents keep reading when GitHub cannot answer.** While GitHub is unreachable, erroring or out of budget, a cached
  copy is served and marked with its age, so a script can tell it from a live one.
- **Find the agent that spends the budget.** `GET /stats` counts requests, upstream calls, cache outcomes and refusals
  for each client by name.
- **Add a second bucket for reads.** A GitHub App has its own rate limit: point `read` at an App and `write` at your
  token ([configuration](docs/guide/configuration.md#credentials)).

It works with the tools agents already use: unmodified `gh`, `git` and
[github-mcp](docs/guide/clients.md#github-mcp).

## Try all of it with no GitHub account

[`examples/offline/run.sh`](examples/offline/run.sh) starts ghgate in front of a
[stand-in GitHub](examples/offline/fake_github.py) on your machine, with a read-only agent and a writing one. It needs
`ghgate`, curl and Python 3, and ports 8898, 8899 and 18080. From a clone, with `ghgate` installed as in the [Quickstart](#quickstart):

```bash
bash examples/offline/run.sh
```

Output of one run with ghgate 1.2.1, the proxy's `Connection Established` lines left out and one message shortened:

```text
== 50 agents ask the same question at once
     49 X-Ghgate-Cache: coalesced
      1 X-Ghgate-Cache: miss
calls that reached GitHub: 1
== the same question later
HTTP/1.1 200 OK
X-Ghgate-Cache: revalidated
== an agent with a read-only pass tries to write
HTTP/1.1 403 Forbidden
{"message":"ghgate: this client token cannot write"}
== an agent that may write tries to delete the repository
HTTP/1.1 403 Forbidden
{"message":"ghgate: deleting or transferring a repository is never routed for any client or credential. This is a fixed rule of ghgate."}
== GitHub goes away
HTTP/1.1 200 OK
X-Ghgate-Cache: stale
X-Ghgate-Stale: true
X-Ghgate-Stale-Age: 0
X-Ghgate-Stale-Reason: upstream unreachable
== who spent what
reader requests 53 upstream 2 cache {'bypass': 1, 'coalesced': 49, 'miss': 1, 'revalidated': 1, 'stale': 1} refused 1
writer requests 1 upstream 0 cache {'bypass': 1} refused 1
```

The reader made 53 requests and GitHub saw 2 of them, the second a check that costs nothing against the limit.

## Quickstart

Install the latest release on Linux or macOS (the script checks the SHA-256), then write a config with one read-only client:

```sh
curl -fsSL https://github.com/Egoushka/ghgate/releases/latest/download/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
cat > ghgate.json <<JSON
{
  "clients": [{"name": "agent", "token_sha256": "$(printf %s "$TOKEN" | ghgate hash-token)", "can_write": false}],
  "read": {"pat_env": "GHGATE_PAT"}
}
JSON
ghgate version
```

Start it with a GitHub token. This takes the one your `gh` already uses; the agent never sees it:

```text
GHGATE_PAT=$(gh auth token) ghgate serve --config ghgate.json 2> serve.log &
until ghgate healthcheck --config ghgate.json 2>/dev/null; do sleep 0.2; done
ghgate ca --config ghgate.json > ca.pem
cat /etc/ssl/certs/ca-certificates.crt ca.pem > bundle.pem
```

Then point an agent's shell at it and read the same thing twice:

```text
export HTTPS_PROXY="http://x:$TOKEN@127.0.0.1:8899" SSL_CERT_FILE=$PWD/bundle.pem GH_TOKEN="$TOKEN"
gh api repos/cli/cli --include | grep -i x-ghgate-cache    # miss
gh api repos/cli/cli --include | grep -i x-ghgate-cache    # revalidated: checked with GitHub, not counted
```

`/etc/ssl/certs/ca-certificates.crt` is the system CA bundle on Debian and Ubuntu; use your system's. To build from source or run the image, see the [Quickstart guide](docs/guide/quickstart.md).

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

## What it does not do

- It is not a general HTTPS proxy: it intercepts `api.github.com` and `github.com` by default; tunnelling other hosts is off unless you set `tunnel_others`.
- The admin listener has no authentication: keep it on a private network.
- No disk cache, no per-client budgets, no webhook-fed state, no dashboard.
- It cannot give an agent more access than the credentials you give ghgate.
- Read-only clients get git upload-pack on `github.com` only; no LFS batch, no archive or raw downloads, no web pages.

## How it works

Reads (`GET`, and GraphQL documents without a `mutation`) use the read credential and are cached. Everything else uses the write credential and needs `can_write`. A write drops the cached entries of the repo it touched. Below `floor` remaining calls, reads get `429` with `Retry-After`. `GET /stats`, `GET /healthz` and `GET /ca.pem` are on the admin listener. Logs are one JSON line per request and never hold tokens, query strings or bodies.

Each intercepted host has its own CA with x509 name constraints: it can sign for that exact host only.

## Where it is going

The [spec](SPEC.md#not-in-v0) lists what is left out today. None of it is scheduled.

| What | State |
|---|---|
| Shared cache, client passes, broker mode, stale copies, per-client counts | Works today |
| Waiting on CI that costs no calls, from webhook-fed state | Idea |
| An MCP endpoint with compact answers shaped for agents | Idea |
| Per-client budgets | Idea |
| A disk cache and a dashboard | Idea |

## Help and feedback

- **Guide:** [Quickstart](docs/guide/quickstart.md) · [Connect gh, git and github-mcp](docs/guide/clients.md) · [Configuration](docs/guide/configuration.md) · [Broker mode](docs/guide/broker-mode.md) · [How it works](docs/guide/how-it-works.md) · [Troubleshooting](docs/guide/troubleshooting.md)
- **Spec:** [SPEC.md](SPEC.md) · [THREAT-MODEL.md](THREAT-MODEL.md) · [UPGRADING.md](UPGRADING.md)
- **Something broke or surprised you:** [open an issue](https://github.com/Egoushka/ghgate/issues/new/choose). Include the output of `ghgate doctor --config ghgate.json`.
- **A question, or you tried it and have thoughts:** [Discussions](https://github.com/Egoushka/ghgate/discussions).
- **A security problem:** follow [SECURITY.md](.github/SECURITY.md), not a public issue.
- **Contributing:** [CONTRIBUTING.md](.github/CONTRIBUTING.md).

## Licence

[MIT](LICENSE).
