<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/banner-dark.svg">
  <img alt="ghgate: Run gh, git and github-mcp for your AI agents through one proxy that caches and revalidates GitHub reads and keeps the real tokens away from the agents." src=".github/readme/banner-light.svg" width="100%">
</picture>

<p>
  <a href="https://github.com/Egoushka/ghgate/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Egoushka/ghgate/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-5f5a51"></a>
</p>

Run gh, git and github-mcp for your AI agents through one proxy that caches and revalidates GitHub reads and keeps the real tokens away from the agents.

**Status: v0.** It works and has tests; the spec lists what it does not do yet ([SPEC.md](SPEC.md)).

Agents that share one GitHub account burn its rate limit on the same reads, and each of them holds a token that can do
anything the account can. ghgate sits between them and GitHub as an ordinary forward proxy: an agent gets its own
client token, ghgate swaps in the real credential on the way out, answers repeated reads from a cache it first
re-checks with GitHub, and refuses what that client may not do. `gh`, `git` and github-mcp need no change beyond
two environment variables.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/readme/demo-dark.svg">
  <img alt="Terminal recording: gh through ghgate: a miss, a revalidated hit, a refused write (docs/demo.md)" src=".github/readme/demo-light.svg">
</picture>

<sub>One real run, quoted from <a href="docs/demo.md">docs/demo.md</a>: the first read reaches GitHub, the second is served after an ETag check, and a client token without write access is refused.</sub>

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

## What it does not do

- It is not a general HTTPS proxy: it intercepts `api.github.com` and `github.com` (`intercept_hosts`); tunnelling other
  hosts is off unless you set `tunnel_others`.
- The admin listener has no authentication: keep it on a private network.
- No disk cache, no per-client budgets, no webhook-fed state, no dashboard ("Not in v0" in [SPEC.md](SPEC.md)).
- It cannot give an agent more access than the credentials you give ghgate.

## How it works in short

Reads (`GET`, and GraphQL documents without a `mutation`) use the read credential and are cached. Everything else uses the
write credential and needs `can_write`; a write drops the cached entries of the repo it touched. Below `floor` remaining
calls, reads get `429` with `Retry-After`. `GET /stats`, `GET /healthz` and `GET /ca.pem` are on the admin listener. Logs are one JSON
line per request and never hold tokens, query strings or bodies.

Tests: `go vet ./... && go test -race ./...`. Live check: `scripts/e2e.sh` (needs a real PAT).

## Client setup

Scope the proxy to GitHub traffic only.

- **gh**: a wrapper earlier on `PATH` than the real `gh`:
  ```sh
  #!/bin/sh
  export HTTPS_PROXY=http://x:<client token>@127.0.0.1:8899 SSL_CERT_FILE=/path/to/bundle.pem GH_TOKEN=<client token>
  exec /usr/bin/gh "$@"
  ```
- **git**, per URL, so other remotes are untouched:
  ```sh
  git config --global http.https://github.com/.proxy http://x:<client token>@127.0.0.1:8899
  git config --global http.https://github.com/.sslCAInfo /path/to/bundle.pem
  ```
  Give git the client token as the Basic password (a credential helper, or `https://x:<client token>@github.com/...`).
- **github-mcp**: set the same `HTTPS_PROXY` (with the token in it), `SSL_CERT_FILE` and `GITHUB_PERSONAL_ACCESS_TOKEN=<client token>` in its
  environment (or on its container).

A client token is checked against the SHA-256 stored in the config, then replaced by the real credential upstream.

**The token goes in the proxy URL too.** `CONNECT` itself needs the client token as `Proxy-Authorization`, or ghgate answers
`407`. Checked: Go's `net/http` (so `gh`) sends the userinfo of `HTTPS_PROXY=http://x:TOKEN@host:port` as a Basic
`Proxy-Authorization` on the first `CONNECT`; git (libcurl) sends none at first, gets the `407` with
`Proxy-Authenticate: Basic`, and retries on the same connection with it (git 2.39.5). Inside the tunnel the usual
`Authorization` check still applies.

**Tunnelling other hosts** is off by default (`tunnel_others`). When on, it refuses loopback, private, link-local, CGNAT
and other internal destinations, and the admin listener.

**GitHub App mode.** A request with an owner in the path (`/repos/o/...`, `/orgs/o`, `/users/o`) uses that owner's
installation. A request without one (GraphQL, `/user`, `/repositories/N`) uses the installation of `default_owner` when
you set it. Otherwise only clients with `can_write` get it, read with the `write` credential; a read-only client gets `403` before
anything goes upstream. GraphQL answers a repository the installation cannot see with `200` and partial data, not a 404, so the
write-credential retry does not cover it.

**Broker mode.** With an `app` write credential, a client may carry `repos` (`owner/name` or `owner/*`) and `perms`
(`{"contents":"write"}`): it is refused anything outside those repositories, and its writes use an installation token
narrowed to them at mint time. Consumers that cannot use a proxy (a `git pull` job) fetch a one-hour token with
`curl -s -X POST -H "Authorization: Bearer $CLIENT_TOKEN" -d '{"repos":["o/r"],"permissions":{"contents":"read"}}' http://ghgate:8899/v1/token`.
No PAT is needed anywhere an App can act. See SPEC.md, "Broker mode".

**Read-only clients and git.** A client without `can_write` gets git upload-pack on `github.com` and nothing else there:
no LFS batch, no archive or raw downloads, no web pages. Give such a client `can_write`, or use the API, for those.

## Run it in a container

`ghcr.io/egoushka/ghgate:<version>` is a static binary on distroless (no shell), running as uid 65532 with `/state`
(mode 0700) for the CA keys: mount a volume there and set `"state_dir": "/state"`. A fresh volume may come up 0755;
ghgate sets a state directory it owns to 0700 and refuses one owned by another user that others can read. Secrets reach it as environment
variables, so credentials take an env form next to the file form:

```json
"read":  {"app": {"id": 123456, "key_env": "GHGATE_APP_KEY"}},
"write": {"pat_env": "GHGATE_PAT"}
```

`key_env` holds the App key as PEM text or as its base64. Each credential names exactly one of file or env; env is read
once at start. See `ghgate.container.example.json` (listeners on `0.0.0.0`, which is only safe on a private network: the
admin listener has no authentication). The image runs `serve --config /etc/ghgate/ghgate.json` by default; mount the
config there. Compose health check, with no shell: `test: ["CMD", "/ghgate", "healthcheck", "--config", "/etc/ghgate/ghgate.json"]`.
Clients fetch the CA with `curl http://<ghgate>:8898/ca.pem` (public certificates only).

Each intercepted host has its own CA with x509 name constraints: it can sign for that exact host only, not for its
subdomains, IP addresses, emails or URIs. Checked with Go and with OpenSSL (`openssl verify`: `evil.github.com` fails with
"excluded subtree violation"). A CA left from an older single-CA state directory is refused at start-up; move `ca.pem` and
`ca.key` out of `state_dir` and re-trust the new bundle. Clients trust it through a CA
bundle they are pointed at, never the system store.

## How it differs

- [ghx](https://github.com/brunoborges/ghx) wraps `gh` commands with a 30 s TTL cache on one machine, and passes
  `run watch` through. ghgate works one layer down, at the HTTP proxy, so any client is covered.
- Prow's [ghproxy](https://docs.prow.k8s.io/docs/ghproxy/) is an ETag reverse proxy and needs clients that can change
  their API base URL. ghgate is a standard forward proxy.
- ghgate also revalidates every cache hit (a copy is served stale only when GitHub cannot answer, marked with its age), splits read and write credentials, never hands the real
  credentials to agents, and counts calls per agent.

## Docs

- [Guide](docs/guide/index.md): [Quickstart](docs/guide/quickstart.md) · [Connect gh, git and github-mcp](docs/guide/clients.md) · [Configuration](docs/guide/configuration.md) · [Broker mode](docs/guide/broker-mode.md) · [How it works](docs/guide/how-it-works.md) · [Troubleshooting](docs/guide/troubleshooting.md)
- [SPEC.md](SPEC.md) · [THREAT-MODEL.md](THREAT-MODEL.md) · [UPGRADING.md](UPGRADING.md)

## Help and feedback

- **Something broke or surprised you:** [open an issue](https://github.com/Egoushka/ghgate/issues/new/choose). The bug
  form asks for the output of `ghgate doctor --config ghgate.json`, one redacted report that prints which settings are
  set (never their values) and sends nothing anywhere.
- **A question, or you tried it and have thoughts:** [Discussions](https://github.com/Egoushka/ghgate/discussions).
- **A security problem:** follow [SECURITY.md](.github/SECURITY.md), not a public issue.
- **Contributing:** [CONTRIBUTING.md](.github/CONTRIBUTING.md).

## Licence

[MIT](LICENSE).
