---
title: "Broker mode"
description: "Limit a client to chosen repositories and permissions, and hand out one-hour installation tokens for jobs that cannot use a proxy."
order: 4
section: "Guides"
---

Broker mode needs a GitHub App as the write credential. A client then carries an allowlist of repositories and a ceiling on permissions, and ghgate mints installation tokens narrowed to them. The full design is "Broker mode" in [SPEC.md](../../SPEC.md).

## Limit a client to repositories

Add `repos` and `perms` to a client:

```json title="A scoped client"
{
  "name": "ci-agent",
  "token_sha256": "<hash>",
  "can_write": true,
  "repos": ["my-org/site", "my-org/tools"],
  "perms": {"contents": "write"}
}
```

- `repos` entries are `owner/name`, or `owner/*` for every repository of an owner. Names are lowercased. Anything else fails at start (`must be owner/name or owner/*`). A partial wildcard in the name is not accepted.
- `perms` maps a GitHub permission name to `read`, `write` or `admin`.
- A client with `repos` gets `403` for any request that does not name an allowed repository. Its writes use an installation token narrowed to those repositories at mint time. Its GraphQL requests must name allowed repositories of one owner: a `repository(owner: ..., name: ...)` field or a node id learned from an earlier successful response. Its GraphQL reads and writes also use installation tokens narrowed to those repositories, and GraphQL is refused for a limited client when the needed credential is a PAT.
- `perms` requires an App write credential. Without one, ghgate refuses the config.

If you want a separate App only for scoped clients, set `scoped_write` (it must be an App). Clients without `repos` or `perms` keep using `write`, which can stay a PAT.

`app_write: true` on an unlimited client sends its writes (and, with `default_owner`, its GraphQL and other ownerless calls) through the App too, so a busy agent draws on the App's own rate limit and not on the PAT's. It needs `scoped_write` and `default_owner`. The calls an installation token cannot make (`/user`, `/user/...`, `/notifications`, GraphQL `viewer`) and the 404/403 retry still use `write`, so keep a PAT there.

## Fetch a token for a job that cannot use a proxy

A `git pull` job, for example, can ask ghgate for a one-hour token:

```bash title="Mint a token"
curl -s -X POST -H "Authorization: Bearer $CLIENT_TOKEN" \
  -d '{"repos":["o/r"],"permissions":{"contents":"read"}}' \
  http://ghgate:8899/v1/token
```

The request goes to the proxy listener, not the admin one. The client needs `can_write`, a `repos` allowlist and an App write credential. A repository outside the client's `repos` returns `403`, and so does a permission above the client's `perms`.

## Create the write App

`ghgate app-register` runs GitHub's App manifest flow so you need one browser visit:

```bash title="Register a write App"
./ghgate app-register --key-out ghgate-writer.pem
```

It serves a page on `127.0.0.1:8900` with a button that posts the manifest to GitHub, takes the one-time code from the redirect, converts it, and writes the private key to `--key-out` with mode 0600. The key is never printed. Other flags: `--listen`, `--url` (the base URL your browser uses, when it is not `http://<listen>`), `--name` (default `ghgate-writer`). After it succeeds, install the App on the owners you need and put its ID and key in the config. This command was not run against GitHub when the page was written.

## Inspect what an App can reach

On the admin listener, `GET /installations/{cred}/{owner}` shows the permissions and repositories an App credential (`read`, `write` or `scoped_write`) has for an owner. It never returns a token.
