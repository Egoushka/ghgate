---
title: "Configuration"
description: "Every ghgate command, config key, endpoint and response header, with defaults, plus how to run it in a container."
order: 6
section: "Reference"
---

ghgate reads one JSON file, `ghgate.json` by default. The loader rejects unknown keys. The examples are [ghgate.example.json](../../ghgate.example.json) and [ghgate.container.example.json](../../ghgate.container.example.json).

## Commands

| Command | What it does |
|---|---|
| `ghgate serve --config FILE` | run the proxy and the admin listener |
| `ghgate ca --config FILE` | print the CA certificates (PEM), creating them |
| `ghgate healthcheck --config FILE` | exit 0 if admin `/healthz` answers 200, else 1 |
| `ghgate hash-token` | read a token on stdin, print its SHA-256 |
| `ghgate doctor [--config FILE]` | print a redacted report for a bug report; exit 1 if a check fails |
| `ghgate version` | print the version |
| `ghgate app-register --key-out FILE` | create a write GitHub App; see [Broker mode](broker-mode.md) |

`--config` defaults to `ghgate.json`. `app-register` also takes `--listen` (default `127.0.0.1:8900`), `--url` and `--name` (default `ghgate-writer`). `serve` stops on SIGINT or SIGTERM and gives open requests 5 seconds. `healthcheck` dials loopback when the admin address is a wildcard.

## Config keys

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8899` | proxy listener |
| `admin` | `127.0.0.1:8898` | admin listener, no authentication |
| `state_dir` | `state` | where the per-host CAs are stored |
| `intercept_hosts` | `api.github.com`, `github.com` | hosts ghgate terminates TLS for |
| `tunnel_others` | `false` | allow plain tunnels to other hosts |
| `default_owner` | empty | installation used for requests with no owner |
| `clients` | required | the agents; see below |
| `read` | the `write` credential | credential for reads |
| `write` | the `read` credential | credential for writes |
| `scoped_write` | none | App credential for clients with `repos` or `perms` |
| `cache_mb` | 256 | cache size in MB |
| `max_entry_mb` | 8 | largest cached body in MB |
| `max_inflight_buffers` | 64 | buffered in-flight bodies |
| `fresh_for_ms` | 0 | serve a validated copy this long without asking GitHub |
| `floor` | 300 | read calls left below which reads are refused |
| `write_floor` | 50 | the same for writes |
| `events` | none | budget-reset event; see below |

At least one of `read` and `write` is required, and at least one client. Zero or a negative number for `cache_mb`, `max_entry_mb` or `max_inflight_buffers` means the default. `floor` and `write_floor` set to 0 also mean the default.

### Clients

| Key | Meaning |
|---|---|
| `name` | required, shown in logs and `/stats` |
| `token_sha256` | required, 64 hex characters from `ghgate hash-token` |
| `can_write` | may send writes |
| `app_write` | writes use `scoped_write` (the App) though the client has no `repos` or `perms`; needs `scoped_write` and `default_owner` |
| `repos` | optional allowlist, `owner/name` or `owner/*` |
| `create_private` | user this client may create private repositories for with `POST /user/repos`; needs `can_write`, `repos` and a PAT in `write`. A created repository joins the client's `repos` (kept in `state_dir/created-repos.json`) |
| `perms` | optional permission ceiling, name to `read`, `write` or `admin` |

### Credentials

A credential (`read`, `write`, `scoped_write`) names exactly one of:

| Form | Meaning |
|---|---|
| `{"pat_file": "PATH"}` | a PAT read from a file |
| `{"pat_env": "NAME"}` | a PAT read from an environment variable |
| `{"app": {"id": N, "key_file": "PATH"}}` | a GitHub App, key in a file |
| `{"app": {"id": N, "key_env": "NAME"}}` | a GitHub App, key in an environment variable |

An App needs exactly one of `key_file` and `key_env`. `key_env` holds the key as PEM text or as base64 of it. Environment variables are read once, at start.

### Events

`events` has `url`, `source`, `secret_env` (the name of the variable holding the HMAC secret) and an optional `subject` (default `gh.budget.reset`). ghgate posts to `<url>/publish/<source>` about two seconds after a bucket it refused calls for has reset. This page does not document the receiving side; the code is in [internal/budgetevent/budgetevent.go](../../internal/budgetevent/budgetevent.go).

## Admin endpoints

| Endpoint | Returns |
|---|---|
| `GET /healthz` | `ok` |
| `GET /ca.pem` | the CA certificates, public only |
| `GET /stats` | clients, credentials and cache as JSON |
| `GET /installations/{cred}/{owner}` | what an App can reach for an owner |

Per client, `/stats` has `requests`, `cache` (a count for each outcome), `upstream_calls` and `refusals`.

## Proxy endpoint

`POST /v1/token` on the proxy listener mints an installation token; see [Broker mode](broker-mode.md).

## Response headers

| Header | Meaning |
|---|---|
| `X-Ghgate-Cache` | the cache outcome; see [How it works](how-it-works.md#cache) |
| `X-Ghgate-Stale` | `true` on a stale copy |
| `X-Ghgate-Stale-Age` | seconds since the copy was last validated |
| `X-Ghgate-Stale-Reason` | why the copy was served |

## Run in a container

The image is a static binary on distroless (no shell), running as uid 65532. It has `/state` (mode 0700) for the CA keys, and it runs `serve --config /etc/ghgate/ghgate.json` by default. Mount your config at that path and a volume at `/state`, and set `"state_dir": "/state"`.

Secrets reach the container as environment variables, so use the env forms:

```json
"read":  {"app": {"id": 123456, "key_env": "GHGATE_APP_KEY"}},
"write": {"pat_env": "GHGATE_PAT"}
```

The container example listens on `0.0.0.0`. That is safe only on a private network, because the admin listener has no authentication. A fresh volume may come up with mode 0755: ghgate sets a state directory it owns to 0700, and refuses one owned by another user that others can read.

With no shell, a Compose health check is:

```yaml title="Health check"
healthcheck:
  test: ["CMD", "/ghgate", "healthcheck", "--config", "/etc/ghgate/ghgate.json"]
```

Clients fetch the CA with `curl http://<ghgate>:8898/ca.pem`.
