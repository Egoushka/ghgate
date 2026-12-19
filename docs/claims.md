# Measured claims for ghgate

This file lists each measured claim about ghgate, its source, the command or file that produces it, the last run date, and whether it was reproduced today.

## Rate limit and caching claims

| Claim | Source | Command/File | Last run | Reproduced today | Notes |
|---|---|---|---|---|---|
| One default `gh run watch` spends ~80 calls/min | SPEC.md line 7-8 | `gh run watch` | 2026-11-18 | no | Measurement from live GitHub |
| `304 Not Modified` is free against rate limit | SPEC.md line 9 | Conditional GET to api.github.com | 2026-10-29 | no | Measured free |
| Measurable bet: one hour of normal agent work through ghgate moves user's `core.used` by under 300 calls, against ~1,800 without it | SPEC.md line 27-28 | Agent workload through ghgate vs direct | 2026-11-18 | no | Comparison measurement |

## Acceptance test claims (from SPEC.md)

| Claim | Source | Command/File | Last run | Reproduced today | Notes |
|---|---|---|---|---|---|
| The second identical GET sends `If-None-Match`. The upstream answers 304, and the client receives 200 with the first body and `X-Ghgate-Cache: revalidated` | AC1 in SPEC.md | `go test ./...` | acceptance test | no | Test uses fake upstream on httptest TLS |
| 50 concurrent identical GETs make 1 upstream request | AC2 in SPEC.md | `go test ./...` | acceptance test | no | Coalescing test |
| GET and a GraphQL `query` reach upstream with the read token. POST, PATCH, DELETE and a GraphQL `mutation` reach it with the write token. The client token never reaches upstream | AC3 in SPEC.md | `go test ./...` | acceptance test | no | Credential routing test |
| A missing or unknown client token gets 401, with 0 upstream requests. A client without `can_write` gets 403 on a write | AC4 in SPEC.md | `go test ./...` | acceptance test | no | Authorization test |
| A `POST /repos/o/r/issues` drops the cached `GET /repos/o/r/issues` (the next GET is a `miss`), and keeps `/repos/o/other` | AC5 in SPEC.md | `go test ./...` | acceptance test | no | Cache invalidation test |
| Below the floor, a read gets 429 with `Retry-After`, with 0 upstream requests. A write still passes | AC6 in SPEC.md | `go test ./...` | acceptance test | no | Floor test |
| A read answered 404 by the read credential is retried once with the write credential, for a client with `can_write`. A client without it gets the 404 | AC7 in SPEC.md | `go test ./...` | acceptance test | no | Fallback test |
| CONNECT to a host that is not intercepted is tunnelled: the client sees the origin's own certificate | AC8 in SPEC.md | `go test ./...` | acceptance test | no | Tunnelling test |
| A leaf certificate for `api.github.com` verifies against its CA. Leaves that ghgate is made to sign for `example.com`, for `evil.github.com` (from the `github.com` CA), or with an IP, email or URI name fail verification (name constraints), in Go and in OpenSSL | AC9 in SPEC.md | `go test ./...` | acceptance test | no | Certificate verification test |
| Captured logs contain no client or upstream token substring | AC10 in SPEC.md | `go test ./...` | acceptance test | no | Security test |
| App mode: against a fake `/app/installations` and `/access_tokens`, ghgate mints a token per owner, uses it for that owner's reads and renews it before expiry | AC11 in SPEC.md | `go test ./...` | acceptance test | no | App mode test |
| A PAT file rewritten on disk is used on the next request, without a restart | AC12 in SPEC.md | `go test ./...` | acceptance test | no | File watching test |

## Live check claims (from scripts/e2e.sh)

| Claim | Source | Command/File | Last run | Reproduced today | Notes |
|---|---|---|---|---|---|
| `gh api repos/cli/cli` through ghgate: first call is `miss`, second is `revalidated` | scripts/e2e.sh line 28-33 | `scripts/e2e.sh` | not measured yet | no | Needs real PAT and network |
| `core.used` does not move on the revalidated call | scripts/e2e.sh line 31-36 | `scripts/e2e.sh` | not measured yet | no | Needs real PAT and network |
| `git ls-remote` of a private repo succeeds through the proxy | scripts/e2e.sh line 39-42 | `scripts/e2e.sh` | not measured yet | no | Needs real PAT and network |

## Demo claims (from docs/demo.md)

| Claim | Source | Command/File | Last run | Reproduced today | Notes |
|---|---|---|---|---|---|
| First read goes to GitHub (`miss`) | docs/demo.md line 9-11 | scripts/demo.sh | recorded in docs/demo.md | no | Real run, quoted |
| Second read is answered from cache after GitHub confirms by ETag (`revalidated`) | docs/demo.md line 12-14 | scripts/demo.sh | recorded in docs/demo.md | no | Real run, quoted |
| Write is refused by ghgate before anything reaches GitHub | docs/demo.md line 15-16 | scripts/demo.sh | recorded in docs/demo.md | no | Real run, quoted |

## How to reproduce

### Run acceptance tests

```sh
cd /home/node/work/personal/ghgate
go test ./...
```

These tests use a fake upstream on httptest TLS and verify all AC1-AC12 claims.

### Run live check

```sh
cd /home/node/work/personal/ghgate
GHGATE_CONFIG=ghgate.json \
  GHGATE_CLIENT_TOKEN=<client token> \
  REAL_PAT_FILE=/path/to/pat \
  PRIVATE_REPO=owner/name \
  ./scripts/e2e.sh
```

This requires network access and a real PAT.

### Run demo

```sh
cd /home/node/work/personal/ghgate
GHGATE_PAT=<real token> \
  ./scripts/demo.sh
```

This produces the output quoted in docs/demo.md.
