---
title: "ghgate"
description: "A GitHub gateway for AI agents: a caching forward proxy that keeps the real GitHub tokens away from the agents that use it."
order: 1
section: "Get started"
---

ghgate sits between AI agents and GitHub. Agents point `gh`, `git` or github-mcp at it, and ghgate forwards their requests to GitHub with real credentials that the agents never see.

## What it does

- **Caches and coalesces reads.** The same read from several agents goes to GitHub once.
- **Revalidates every hit.** A cached copy is checked with an ETag. GitHub does not count a `304 Not Modified` against your rate limit, so a hit is free.
- **Splits read and write credentials.** Reads can use a GitHub App's own rate-limit bucket. Writes use yours (a personal access token or another App).
- **Hides the real tokens.** Each agent gets a client token. ghgate checks its SHA-256 against the config and swaps in the real credential on the way out.
- **Counts calls per agent.** `GET /stats` on the admin listener shows requests, cache outcomes, upstream calls and refusals for each client.

Unmodified `gh`, `git` and github-mcp work through it. ghgate is a standard forward proxy: the client trusts a CA certificate, so there is no change to the client.

## Who it is for

You run several agents (or one busy agent) against GitHub and want one place that holds the credentials, limits what each agent can do, and spares the rate limit.

## What it is not

- It is not a general HTTPS proxy. It intercepts only the hosts in `intercept_hosts` (by default `api.github.com` and `github.com`). Tunnelling other hosts is off unless you set `tunnel_others`.
- It has no authentication on the admin listener. Keep that listener on a private network.
- It has no disk cache, no per-client budgets, no webhook-fed state and no dashboard. See "Not in v0" in [SPEC.md](../../SPEC.md).
- It is not a way to give an agent more access than its credentials already have.

## Status

The README calls this version v0. The Go tests run with a fake upstream (see [SPEC.md](../../SPEC.md)); `scripts/e2e.sh` is a live check that needs a real token ([scripts/e2e.sh](../../scripts/e2e.sh)). The threat model is in [THREAT-MODEL.md](../../THREAT-MODEL.md).

## Where to go next

- [Quickstart](quickstart.md): build it, run it once, make one request through it.
- [Connect gh, git and github-mcp](clients.md)
- [Broker mode](broker-mode.md): scope a client to some repositories and mint short-lived tokens.
- [How it works](how-it-works.md)
- [Configuration](configuration.md): every config key, command and endpoint.
- [Troubleshooting](troubleshooting.md), which ends with how to report a problem.

MIT licensed ([LICENSE](../../LICENSE)).
