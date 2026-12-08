#!/usr/bin/env bash
# Clean-install check: acts as a stranger on a bare machine. Fresh HOME, an empty working directory, a bare PATH, nothing
# from this checkout. Installs the latest published release with its install.sh, runs ghgate once, then `ghgate doctor`.
# Exit 0 only when every step worked. No published release is a failure, not a skip.
# Optional: GH_TOKEN raises the GitHub API rate limit; it is never required.
set -euo pipefail

REPO=Egoushka/ghgate
BIN=ghgate

fail() { echo "OUTSIDER-FAIL: $*" >&2; exit 1; }

work=$(mktemp -d)
server=
cleanup() {
  [ -z "$server" ] || kill "$server" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT

export HOME="$work/home"
mkdir -p "$HOME" "$work/empty"
cd "$work/empty"
export PATH=/usr/local/bin:/usr/bin:/bin
unset XDG_CONFIG_HOME XDG_DATA_HOME XDG_CACHE_HOME

command -v curl >/dev/null || fail "curl is required on the machine"

auth=()
[ -z "${GH_TOKEN:-}" ] || auth=(-H "Authorization: Bearer $GH_TOKEN")

echo "== latest release of $REPO"
code=$(curl -sS -o "$work/latest.json" -w '%{http_code}' ${auth[@]+"${auth[@]}"} \
  -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/$REPO/releases/latest") \
  || fail "could not reach the GitHub API"
case "$code" in
  200) ;;
  404) fail "$REPO has no published release yet; there is nothing to install" ;;
  403 | 429) fail "GitHub API rate limit (HTTP $code); set GH_TOKEN and retry" ;;
  *) fail "GitHub API answered HTTP $code" ;;
esac
tag=$(sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' "$work/latest.json" | head -n 1)
[ -n "$tag" ] || fail "the latest release has no tag_name"
echo "latest: $tag"

echo "== install from the release asset"
curl -fsSL "https://github.com/$REPO/releases/download/$tag/install.sh" -o "$work/install.sh" \
  || fail "release $tag has no install.sh asset"
INSTALL_DIR="$HOME/.local/bin" VERSION="$tag" sh "$work/install.sh"
export PATH="$HOME/.local/bin:$PATH"
command -v "$BIN" >/dev/null || fail "$BIN is not on PATH after install"

echo "== version"
"$BIN" version

echo "== first run: hash a token, create the CA, serve, health check"
token=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
hash=$(printf %s "$token" | "$BIN" hash-token)
[ "${#hash}" -eq 64 ] || fail "hash-token did not print a SHA-256"

# Any free local port for the admin listener: a connect that fails means nobody listens there.
admin=
for _ in $(seq 1 50); do
  p=$((20000 + RANDOM % 30000))
  if ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then admin=$p; break; fi
done
[ -n "$admin" ] || fail "no free local port found"

cat > ghgate.json <<JSON
{
  "listen": "127.0.0.1:0",
  "admin": "127.0.0.1:$admin",
  "state_dir": "$work/state",
  "clients": [{"name": "outsider", "token_sha256": "$hash", "can_write": false}],
  "read": {"pat_env": "GHGATE_PAT"}
}
JSON
export GHGATE_PAT=outsider-placeholder-not-a-credential

"$BIN" ca --config ghgate.json | grep -q 'BEGIN CERTIFICATE' || fail "ghgate ca printed no certificate"

"$BIN" serve --config ghgate.json >"$work/serve.log" 2>&1 &
server=$!
until "$BIN" healthcheck --config ghgate.json >/dev/null 2>&1; do
  kill -0 "$server" 2>/dev/null || { cat "$work/serve.log" >&2; fail "ghgate serve exited before it was healthy"; }
  sleep 0.2
done
echo "serve: healthy"

echo "== doctor"
"$BIN" doctor --config ghgate.json || fail "ghgate doctor reported a failed check"

echo "OUTSIDER-OK: $BIN $tag installed from the release and ran"
