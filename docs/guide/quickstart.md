---
title: "Quickstart"
description: "Build ghgate, write a config, run the proxy, trust its CA and make one GitHub request through it."
order: 2
section: "Get started"
---

You build one static binary, give it a config with a client token and one GitHub credential, and send one request through it.

## Install

### Requirements

- Go 1.27 or newer (`go 1.27` in [go.mod](../../go.mod)) to build from source, or a container runtime to use the image.
- A GitHub credential ghgate can use: a personal access token (PAT), or a GitHub App ID with its private key.
- The `gh` CLI, only for the check at the end.

### Build from source

```bash title="Build"
git clone https://github.com/Egoushka/ghgate.git
cd ghgate
go build -o ghgate ./cmd/ghgate
```

### Release archive

The README gives an install script that downloads the archive for your OS and CPU from the latest release, checks its SHA-256 and puts `ghgate` in `~/.local/bin` (`INSTALL_DIR` and `VERSION` change that). It is not verified here: when this page was written the repository had no GitHub release and the script was not in the repository. Check the [README](../../README.md#install) first, and build from source if the download fails.

Check any install with `ghgate version`.

### Container image

The release workflow ([release-image.yml](../../.github/workflows/release-image.yml)) publishes `ghcr.io/egoushka/ghgate:<version>` for `linux/amd64` when a `v*` tag is pushed. The image is a static binary on distroless, runs as uid 65532 and has no shell. Whether a given tag is published, and whether the package is public, is not verified here; build from source if a pull fails. See [Run in a container](configuration.md#run-in-a-container).

## Write a config

Create a client token and hash it. ghgate stores only the hash:

```bash title="Hash a client token"
printf %s "choose-a-long-random-token" | ./ghgate hash-token
```

The command prints a 64-character hex string. Copy the example config and fill it in:

```bash
cp ghgate.example.json ghgate.json
```

For a first run, use one client and a PAT in a file:

```json title="ghgate.json"
{
  "clients": [
    {"name": "agent-writer", "token_sha256": "<the hash from above>", "can_write": true}
  ],
  "write": {"pat_file": "/path/to/pat"}
}
```

The PAT file holds the token only. A credential names exactly one of `pat_file`, `pat_env` or `app`. If you set only `write`, ghgate uses it for reads too. Every other key has a default; see [Configuration](configuration.md).

> [!WARNING]
> An unknown key in the config is an error: ghgate rejects the file. Remove the `<...>` placeholders from the example before you start.

## Run it

```bash title="Start the proxy"
./ghgate serve --config ghgate.json
```

ghgate logs one JSON line per request to stderr. By default the proxy listens on `127.0.0.1:8899` and the admin listener on `127.0.0.1:8898`. On start it creates `state/ca/<host>/ca.pem` and `ca.key` for each intercepted host.

## Trust the CA

Each intercepted host has its own CA. Print the certificates and add them to a bundle that only your client reads:

```bash title="Build a CA bundle"
./ghgate ca --config ghgate.json > ghgate-ca.pem
cat /etc/ssl/certs/ca-certificates.crt ghgate-ca.pem > bundle.pem
```

The path of the system bundle differs between systems; use yours. Do not add the CA to the system trust store. Point only the clients that use ghgate at `bundle.pem`.

## Make one request

```bash title="Call GitHub through ghgate"
HTTPS_PROXY=http://x:choose-a-long-random-token@127.0.0.1:8899 \
SSL_CERT_FILE=$PWD/bundle.pem \
GH_TOKEN=choose-a-long-random-token \
gh api /repos/<owner>/<repo>
```

Replace `<owner>/<repo>` with a repository the credential can read. The client token goes in the proxy URL and in `GH_TOKEN`. See [Connect gh, git and github-mcp](clients.md) for why both are needed.

## How you know it worked

- The `gh api` call prints GitHub's JSON.
- The admin listener counts it:

  ```bash title="Read the stats"
  ./ghgate healthcheck --config ghgate.json && echo healthy
  ```

  `healthcheck` exits 0 when `GET /healthz` on the admin listener answers 200. For the counters, open `http://127.0.0.1:8898/stats` in a browser or fetch it with any HTTP client. Under `clients.agent-writer`, `requests` is at least 1.
- Run the same read twice. In `cache`, the first is a `miss` and the second a `revalidated` (the copy was checked with an ETag). These outcome names come from the code; this check was not run against live GitHub when the page was written.

If a step fails, see [Troubleshooting](troubleshooting.md).
