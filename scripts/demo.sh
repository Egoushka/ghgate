#!/usr/bin/env bash
# The run quoted in docs/demo.md. Needs a built ghgate on PATH, the real gh, and a GitHub token in GHGATE_PAT
# (never printed). Writes its files to a temporary directory.
set -euo pipefail
cd "$(mktemp -d)"
run() { printf '$ %s\n' "$1"; bash -c "$1"; }
TOKEN=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'); export TOKEN
cat > ghgate.json <<JSON
{
  "listen": "127.0.0.1:8899",
  "admin": "127.0.0.1:8898",
  "state_dir": "state",
  "clients": [{"name": "agent", "token_sha256": "$(printf %s "$TOKEN" | ghgate hash-token)", "can_write": false}],
  "read": {"pat_env": "GHGATE_PAT"}
}
JSON
ghgate serve --config ghgate.json > serve.log 2>&1 &
srv=$!; trap 'kill $srv' EXIT
until ghgate healthcheck --config ghgate.json >/dev/null 2>&1; do sleep 0.2; done
ghgate ca --config ghgate.json > ca.pem
cat /etc/ssl/certs/ca-certificates.crt ca.pem > bundle.pem
export HTTPS_PROXY="http://x:$TOKEN@127.0.0.1:8899" SSL_CERT_FILE=bundle.pem GH_TOKEN="$TOKEN"
q="gh api repos/cli/cli --include | grep -iE '^HTTP|^x-ghgate-cache'"
run "$q"
run "$q"
run "gh api -X PUT user/starred/Egoushka/ghgate 2>&1 | tail -1 || true"
