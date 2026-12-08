# Demo: the same read twice, then a write that is refused

One real run of the commands in [scripts/demo.sh](../scripts/demo.sh), against api.github.com, with ghgate built from `main` (the script was run from a scratch directory; the commands and output are the same). The agent is
the unmodified `gh`, pointed at ghgate through `HTTPS_PROXY` and given a client token that cannot write. The first read
goes to GitHub (`miss`); the second is answered from the cache after GitHub confirms by ETag that the copy is current
(`revalidated`). The write is refused by ghgate before anything reaches GitHub.

```text
$ gh api repos/cli/cli --include | grep -iE '^HTTP|^x-ghgate-cache'
HTTP/1.1 200 OK
X-Ghgate-Cache: miss
$ gh api repos/cli/cli --include | grep -iE '^HTTP|^x-ghgate-cache'
HTTP/1.1 200 OK
X-Ghgate-Cache: revalidated
$ gh api -X PUT user/starred/Egoushka/ghgate 2>&1 | tail -1 || true
gh: ghgate: this client token cannot write (HTTP 403)
```
