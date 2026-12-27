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

## Help and feedback

- **Guide:** [Quickstart](docs/guide/quickstart.md) · [Connect gh, git and github-mcp](docs/guide/clients.md) · [Configuration](docs/guide/configuration.md) · [Broker mode](docs/guide/broker-mode.md) · [How it works](docs/guide/how-it-works.md) · [Troubleshooting](docs/guide/troubleshooting.md)
- **Spec:** [SPEC.md](SPEC.md) · [THREAT-MODEL.md](THREAT-MODEL.md) · [UPGRADING.md](UPGRADING.md)
- **Something broke or surprised you:** [open an issue](https://github.com/Egoushka/ghgate/issues/new/choose). Include the output of `ghgate doctor --config ghgate.json`.
- **A question, or you tried it and have thoughts:** [Discussions](https://github.com/Egoushka/ghgate/discussions).
- **A security problem:** follow [SECURITY.md](.github/SECURITY.md), not a public issue.
- **Contributing:** [CONTRIBUTING.md](.github/CONTRIBUTING.md).

## Licence

[MIT](LICENSE).
