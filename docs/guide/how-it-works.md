---
title: "How it works"
description: "How ghgate classifies a request, picks a credential, serves it from cache, and protects the rate limit."
order: 5
section: "Concepts"
---

A client opens a `CONNECT` tunnel to ghgate for `api.github.com` or `github.com`. ghgate terminates TLS with a certificate from that host's own CA, reads the request inside, and decides what to do with it.

## Reads and writes

- **Reads** are `GET` requests and GraphQL documents without a `mutation`. They use the read credential and are cached.
- **Everything else** is a write. It uses the write credential and needs a client with `can_write`. A write drops the cached entries of the repository it touched.
- For a repository deletion or transfer, ghgate answers `403` with the message “ghgate: deleting or transferring a repository is never routed for any client or credential. This is a fixed rule of ghgate.”

## Credentials

Each credential is a PAT (`pat_file` or `pat_env`) or a GitHub App (`app` with an ID and `key_file` or `key_env`). In App mode:

- A request with an owner in the path (`/repos/o/...`, `/orgs/o`, `/users/o`) uses that owner's installation.
- A request with no owner (GraphQL, `/user`, `/repositories/N`) uses the installation of `default_owner` if you set it. Otherwise only clients with `can_write` get it, and the read goes out with the `write` credential. A read-only client gets `403` before anything goes upstream.
- GraphQL answers a repository the installation cannot see with `200` and partial data, not a 404, so the write-credential retry does not cover it.

A read that comes back `404` or `403` (the read App is not installed on that owner, or cannot see the repository) is retried once with the write credential, for clients that may write. If the read App is not installed on the owner, the read answers `404 Not Found` and the retry follows.

## Cache

- Every cache hit is revalidated with the stored ETag. A `304` from GitHub is not counted against the rate limit.
- Concurrent identical reads share one upstream call. Their outcome is `coalesced`.
- With `fresh_for_ms` above 0, a copy validated that recently is served without asking GitHub (`fresh`).
- The cache is in memory (`cache_mb`, default 256). An entry larger than `max_entry_mb` is not stored. `max_inflight_buffers` caps buffered in-flight bodies.

The `X-Ghgate-Cache` response header carries the outcome:

| Outcome | Meaning |
|---|---|
| `miss` | not cached; fetched and stored |
| `revalidated` | cached copy confirmed by a `304` |
| `coalesced` | shared another request's upstream call |
| `fresh` | served inside the `fresh_for_ms` window |
| `stale` | GitHub could not answer; the old copy is served |
| `bypass` | not cacheable, a write, or refused by ghgate |

## Stale copies

A copy is served stale only when GitHub cannot answer: the upstream is unreachable, answers 5xx or `429`, or answers `403` with rate limiting, or the rate-limit floor is reached. The response carries `X-Ghgate-Stale: true`, `X-Ghgate-Stale-Age` (seconds since the last validation), `X-Ghgate-Stale-Reason` and `Warning: 110 ghgate "Response is Stale"`.

## Rate-limit floor

ghgate tracks each credential's remaining calls per GitHub rate-limit resource. Below `floor` (default 300) a read gets `429` with `Retry-After`, unless a cached copy can be served stale. Writes use `write_floor` (default 50). The `429` body names the resource, the calls left and when it resets.

If `events` is set, ghgate also posts a `gh.budget.reset` event shortly after a bucket it refused calls for has reset.

## The CA

Each intercepted host has its own CA with x509 name constraints: it can sign for that exact host only, not for subdomains, IP addresses, emails or URIs. The README records that this was checked with Go and with OpenSSL. CA keys live under `state_dir` and must not be readable by group or others. Clients trust the certificates through a CA bundle they are pointed at, never the system store.

## Logs and secrets

Logs are one JSON line per request on stderr and never hold tokens, query strings or bodies. Credentials are read once at start. The threat model is in [THREAT-MODEL.md](../../THREAT-MODEL.md).
