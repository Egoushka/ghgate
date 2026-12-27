# Threat model

**What we are working on.**
- ghgate is a forward proxy that agents use to reach GitHub.
- It holds the real GitHub credentials: a PAT, often with admin rights, and a GitHub App private key.
- It holds a CA that it uses to intercept `api.github.com` and `github.com` for its own clients.

**What can go wrong, and what we do about it.**

| Threat | Mitigation |
|---|---|
| A stolen CA key lets someone intercept any TLS site for clients that trust it. | One CA per intercepted host, each constrained to that exact host (subdomains excluded) and excluding all IP, email and URI names, so a leaked key forges one GitHub host and nothing else (AC9, checked in Go and OpenSSL). Clients trust the bundle only through `SSL_CERT_FILE`/`sslCAInfo`, never the system store. The key files are mode 0600, and ghgate refuses to start when a key or the state directory is group- or world-accessible. |
| Anyone who reaches the listener spends the owner's PAT. | Every intercepted request needs a client token. Only SHA-256 hashes are stored. The listener binds to loopback or a private address, never `0.0.0.0` by default. |
| An agent that should only read pushes or merges. | `can_write` per client; without it, every write method, GraphQL mutation and `git-receive-pack` gets 403. |
| The proxy becomes an open relay, or a way into the internal network. | `tunnel_others` defaults to false. `CONNECT` itself needs the client token (`Proxy-Authorization`, else 407). Tunnels refuse loopback, private, link-local, ULA, CGNAT, unspecified and multicast addresses, checked on the dialled IP so DNS rebinding cannot get past it, never reach the admin listener, and close when idle. The listener is not public. |
| Cache poisoning or a cross-identity leak: a write-scoped answer is served to a read-only client. | The cache key includes the credential kind, and the write-credential retry after a 404/403 happens only for clients with `can_write` (read-only clients never see an answer fetched with the write credential). Entries are stored only from upstream responses. Every hit is revalidated, so a revoked resource answers 404 upstream and the entry is dropped. |
| A limited client smuggles another repository into GraphQL. | Its request must name repositories of one owner, either `repository(owner:, name:)` fields or node ids learned from earlier successful responses. Unknown ids, `viewer`, multiple owners, malformed bodies and GraphQL on non-POST paths are refused before upstream. The one exception reads no repository: a query made only of `__type`, `__schema` or `__typename`. Its GraphQL reads and writes use installation tokens narrowed to its repository names (and `perms` for writes), so even a parsing mistake cannot reach another repository, and its GraphQL never receives the PAT. |
| In a container, the admin listener on `0.0.0.0` exposes `/stats` (client names, call counts) to whatever can reach it; `/ca.pem` is public by design. | The admin listener has no authentication by design. Publish it only on a private network, never on a public interface; `/ca.pem` carries certificates only, never keys. |
| A limited client with `create_private` misuses the write PAT. | Only `POST /user/repos` with `private: true` and four known fields uses it, with a body ghgate builds itself. A leaked client token can create private repositories for that user, and reaches only those it created plus its `repos`. |
| Secrets end up in logs. | No token, `Authorization` value or body is ever logged; AC10 tests it. Credentials read from the environment (`pat_env`, `key_env`) are read once at start; errors name the variable, never its value. |
| A GraphQL mutation hidden from the parser gets the read credential. | The body must be one object with exactly the keys `query`, `variables`, `operationName` (matched case-sensitively, no duplicates); batches and anything unparseable are writes. The read credential has fewer rights than the write one, so a misrouted mutation fails rather than escalating. When no separate read credential exists, every GraphQL POST needs `can_write`. |
| A read-only client pushes through `github.com`, or smuggles a method (`X-HTTP-Method-Override`). | Only exact upload-pack paths are read-only (percent-encoding and `;` are refused); everything else on `github.com` needs `can_write`. Method-override headers are stripped before anything goes upstream. |

**Did we do a good enough job.** Every mitigation above has an acceptance check in `SPEC.md`, except "not public",
which is a property of the deployment.

## Known limits

None.
