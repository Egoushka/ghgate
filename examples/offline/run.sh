#!/usr/bin/env bash
# ghgate against a stand-in GitHub on this machine: no account, no token, nothing leaves 127.0.0.1.
# Needs ghgate, curl and python3 on PATH, and ports 8898, 8899 and 18080 free.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$(mktemp -d)"
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT

token() { head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
reader=$(token) writer=$(token)
cat > ghgate.json <<JSON
{
  "clients": [
    {"name": "reader", "token_sha256": "$(printf %s "$reader" | ghgate hash-token)", "can_write": false},
    {"name": "writer", "token_sha256": "$(printf %s "$writer" | ghgate hash-token)", "can_write": true}
  ],
  "read": {"pat_env": "PRETEND_PAT"},
  "upstream_api": "http://127.0.0.1:18080"
}
JSON
python3 "$here/fake_github.py" 18080 2> upstream.log & github=$!
PRETEND_PAT=not-a-real-token ghgate serve --config ghgate.json 2> serve.log &
until ghgate healthcheck --config ghgate.json 2>/dev/null; do sleep 0.2; done
ghgate ca --config ghgate.json > ca.pem

# call TOKEN METHOD PATH: prints the status and ghgate's headers
call() {
  curl -sS -o body -D headers -X "$2" --proxy "http://x:$1@127.0.0.1:8899" --cacert ca.pem \
    -H "Authorization: token $1" "https://api.github.com$3"
  tr -d '\r' < headers | grep -iE '^HTTP/[0-9.]+ [0-9]{3}|^x-ghgate' | grep -vi 'connection established'
}

echo "== 50 agents ask the same question at once"
for _ in $(seq 50); do
  curl -sS -o /dev/null -D - --proxy "http://x:$reader@127.0.0.1:8899" --cacert ca.pem \
    -H "Authorization: token $reader" https://api.github.com/repos/octo/demo | grep -i '^x-ghgate-cache' &
  pids+=($!)
done > outcomes
wait "${pids[@]}"
tr -d '\r' < outcomes | sort | uniq -c
echo "calls that reached GitHub: $(grep -c upstream: upstream.log)"

echo "== the same question later"
call "$reader" GET /repos/octo/demo

echo "== an agent with a read-only pass tries to write"
call "$reader" PATCH /repos/octo/demo || true
cat body; echo

echo "== an agent that may write tries to delete the repository"
call "$writer" DELETE /repos/octo/demo || true
cat body; echo

echo "== GitHub goes away"
kill $github
call "$reader" GET /repos/octo/demo

echo "== who spent what"
curl -sS http://127.0.0.1:8898/stats | python3 -c '
import json, sys
for name, c in sorted(json.load(sys.stdin)["clients"].items()):
    print(name, "requests", c["requests"], "upstream", c["upstream_calls"], "cache", c["cache"], "refused", c["refusals"])'
