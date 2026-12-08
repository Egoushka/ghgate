---
title: "Troubleshooting"
description: "Fix the common ghgate failures: start-up config errors, 407 and 401, 403 refusals, 429 floor, stale copies, CA problems and TLS errors."
order: 7
section: "Reference"
---

Each entry gives the symptom as you see it, the cause and the fix. The messages are the ones in the code.

## ghgate exits at start with a `config:` error

Config errors start with `config:` or `parse <file>:`.

- `parse ghgate.json: json: unknown field "..."`: the loader rejects unknown keys. Fix the key name or remove it.
- `config: client "NAME" needs a name and a 64-hex token_sha256`: the hash is missing, has the wrong length, or is still the `<...>` placeholder from the example. Make it with `printf %s TOKEN | ghgate hash-token`.
- `config: at least one of read or write credentials is required` and `config: at least one client is required`: add the missing section.
- `config: a credential needs exactly one of pat_file, pat_env or app`: a credential sets none or several of them.
- `config: app needs exactly one of key_file or key_env`, `config: app needs id`: complete the `app` block.
- `config: client "NAME" has perms, which only an App write credential can honour`: `perms` needs an App as the write credential (or `scoped_write`).
- `config: client "NAME": repo "X" must be owner/name or owner/*`: fix the `repos` entry.

## ghgate: creds: ... at start or on the first request

- `creds: environment variable NAME is empty or unset`: the variable named by `pat_env` or `key_env` is not set in ghgate's environment.
- `creds: pat file is empty`, `creds: cannot read pat file`: check the path and that the file holds the token.
- `creds: app key is not PEM`, `creds: cannot parse app key`, `creds: app key is not RSA`: the key file is not an RSA private key in PEM. With `key_env`, `creds: NAME is neither PEM nor base64` means the same.

## `ca: ... has mode ...; it must not be group- or world-accessible`

The CA key files in `state_dir` can be read by others. Run `chmod go-rwx` on the file, as the message says. In a container, ghgate sets a state directory it owns to 0700 and refuses one owned by another user that others can read; make the volume private.

## `ca: ... from the old single-CA layout`

A `state_dir` from an older version holds one `ca.pem` and `ca.key` at its top. That CA could sign for subdomains, so ghgate refuses it. Move `ca.pem` and `ca.key` out of `state_dir`, start ghgate to create one CA per host, and trust the new bundle in every client.

## `ca: existing CA permits ... but intercept_hosts is ...`

You changed `intercept_hosts` after the CAs were made. Delete that host's `ca.pem` and `ca.key` in `state_dir` so ghgate issues a new CA, then re-trust the bundle in every client. The same applies to `existing CA lacks the per-host constraints`.

## The client says `407 Proxy Authentication Required`

ghgate's answer is: `ghgate: proxy authentication required (send the client token in Proxy-Authorization)`. The proxy URL has no client token, or the token is wrong. Use `http://x:<client token>@127.0.0.1:8899`. See [Connect gh, git and github-mcp](clients.md).

## The client says `401` with `ghgate: missing or unknown client token`

The request reached ghgate but its `Authorization` token is missing, or its SHA-256 is not in `clients`. Check `GH_TOKEN` (or the git password, or `GITHUB_PERSONAL_ACCESS_TOKEN`) against the config: `printf %s TOKEN | ghgate hash-token` must print the `token_sha256` of a client. Trailing whitespace is trimmed by `hash-token`, so check the token the client actually sends.

## TLS error: unknown certificate authority

The client does not trust ghgate's CA for that host. Point it at the bundle (`SSL_CERT_FILE` for `gh` and github-mcp, `http.<url>.sslCAInfo` for git) and make sure the bundle holds the output of `ghgate ca` for every intercepted host. If you recreated the CAs, rebuild the bundle.

## `421` with `Host header does not match the CONNECT target`

The request inside the tunnel names a different host than the one in `CONNECT`. ghgate refuses it (HTTP 421). Send each request to the host the tunnel was opened for.

## `403` with `tunnelling is disabled`

The client asked for a host that is not in `intercept_hosts`. Either add the host, or set `"tunnel_others": true` (which still refuses internal destinations and the admin listener).

## `403` from ghgate on a write

Check the message:

- `ghgate: this client token cannot write`: the client has no `can_write`.
- `ghgate: this client token is limited to its allowed repositories, and this request names none of them`, or `... is outside this client's repos`: the client has a `repos` allowlist and the request is outside it.
- `ghgate: deleting or transferring a repository is never routed ...`: this is blocked on purpose for every client.
- `ghgate: this request names no owner and no default_owner is set ...`: set `default_owner`, or give the client `can_write`.
- `ghgate: token vending needs a client with can_write and a repos allowlist, and an App write credential`: see [Broker mode](broker-mode.md).

## `403` on git operations other than clone and fetch

A client without `can_write` gets git upload-pack on `github.com` and nothing else there: no LFS batch, no archive or raw downloads, no web pages. Give the client `can_write` or use the API.

## `429` from ghgate: the rate limit has N calls left

The body reads `ghgate: the <resource> rate limit has N calls left (floor F) and resets at <time>`. The credential is below `floor` (reads) or `write_floor` (writes). `Retry-After` and `retry_after` say how many seconds remain. Wait for the reset, batch reads into one GraphQL query, or lower `floor` if you accept less headroom. A cached copy is served stale instead, when there is one.

## A response has `X-Ghgate-Stale: true`

GitHub could not answer (unreachable, 5xx, `429`, or a rate-limiting `403`), or the floor was reached, so ghgate served its old copy. `X-Ghgate-Stale-Age` is how old it is in seconds and `X-Ghgate-Stale-Reason` says why. Retry later for fresh data.

## `502` with `ghgate: write credential unavailable` or `upstream request failed`

ghgate could not get a token or could not reach GitHub. Check the network from ghgate to GitHub and the credential (an App must be installed on the owner). For `cannot reach host` on a tunnel, the destination is not reachable from ghgate.

## A GraphQL query returns `200` with partial data

The read installation cannot see one of the repositories, and GraphQL reports that as partial data, not as a 404. The retry with the write credential does not cover it. Query through a credential that can see the repository.

## `ghgate healthcheck` fails

It prints `healthz returned N` or a connection error and exits 1. Check that `serve` is running, and that the config you pass is the same one `serve` uses, because `healthcheck` reads the admin address from it.

## Report a problem

Run `ghgate doctor --config ghgate.json` first. It prints one markdown report: version, platform, which settings are set (never their values), and checks of the config, the credentials, `state_dir` and the listen addresses. The whole report passes through a redactor, and it opens no connection except to this machine's own listeners. It exits 1 if a check fails.

Then open an issue at [github.com/Egoushka/ghgate/issues/new/choose](https://github.com/Egoushka/ghgate/issues/new/choose). The repository has no issue templates, so write a plain issue and include:

- the `ghgate doctor` report;
- the ghgate version (`ghgate version`) and your OS;
- the exact command or request that failed, with the client token removed;
- the output, including ghgate's stderr lines around the time of the failure (logs hold no tokens, query strings or bodies);
- your config with every secret and hash removed, if you did not paste the doctor report.

Never paste a token, a private key or a `ca.key`.
