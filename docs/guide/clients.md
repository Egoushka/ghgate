---
title: "Connect gh, git and github-mcp"
description: "Point gh, git and github-mcp at ghgate with a client token and a CA bundle, and scope the proxy to GitHub traffic only."
order: 3
section: "Guides"
---

Each client needs three things: the proxy address, the CA bundle that holds ghgate's certificates, and a client token. Scope the proxy to GitHub traffic only, so nothing else goes through it.

## What every client needs

- The proxy address, for example `http://x:<client token>@127.0.0.1:8899`. The user name (`x` here) is not checked; the password is the client token.
- A CA bundle: the system certificates plus ghgate's output of `ghgate ca`. Make it as in the [quickstart](quickstart.md#trust-the-ca). Clients fetch the public certificates from a running ghgate with `GET /ca.pem` on the admin listener.
- The same client token as the API token (`GH_TOKEN` for `gh`).

A client token is checked against the SHA-256 in the config and then replaced by the real credential upstream.

> [!IMPORTANT]
> The token goes in the proxy URL too. A `CONNECT` request needs the client token as `Proxy-Authorization`, or ghgate answers `407`. Inside the tunnel, the usual `Authorization` check still applies.

## gh

Put a wrapper earlier on `PATH` than the real `gh`:

```sh title="gh wrapper"
#!/bin/sh
export HTTPS_PROXY=http://x:<client token>@127.0.0.1:8899 SSL_CERT_FILE=/path/to/bundle.pem GH_TOKEN=<client token>
exec /usr/bin/gh "$@"
```

Go's `net/http` sends the userinfo of `HTTPS_PROXY` as a Basic `Proxy-Authorization` on the first `CONNECT`.

## git

Set the proxy per URL, so other remotes are untouched:

```bash title="git config"
git config --global http.https://github.com/.proxy http://x:<client token>@127.0.0.1:8899
git config --global http.https://github.com/.sslCAInfo /path/to/bundle.pem
```

Give git the client token as the Basic password: a credential helper, or `https://x:<client token>@github.com/...` in the remote URL.

git (libcurl) sends no proxy credentials at first, gets the `407` with `Proxy-Authenticate: Basic`, and retries on the same connection with them. The README records this as checked with git 2.39.5.

## github-mcp

Set these in its environment (or on its container):

```dotenv
HTTPS_PROXY=http://x:<client token>@127.0.0.1:8899
SSL_CERT_FILE=/path/to/bundle.pem
GITHUB_PERSONAL_ACCESS_TOKEN=<client token>
```

## Read-only clients and git

A client without `can_write` gets git upload-pack on `github.com` and nothing else there: no LFS batch, no archive or raw downloads, no web pages. Give that client `can_write`, or use the API, for those.

## Tunnelling other hosts

Off by default (`tunnel_others`). When on, ghgate refuses loopback, private, link-local, CGNAT and other internal destinations, and the admin listener. Only the hosts in `intercept_hosts` are inspected, cached and given real credentials; other hosts pass through as plain tunnels.

## Check the setup

Fetch the stats and look for your client's name under `clients`:

```bash
./ghgate healthcheck --config ghgate.json && echo healthy
```

Then open `http://127.0.0.1:8898/stats`. If a client's requests do not show up, see [Troubleshooting](troubleshooting.md).
