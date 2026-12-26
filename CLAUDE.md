# ghgate

Notes for agents. The README is held to a fixed section layout by the readme check, so this file carries what is not user-facing.

## Landing

This repo lands directly through the landing service (`land = true` in the workspace `repos.toml`, chargehand `land serve`, D-274): `ws ship` hands the commit to the service, which merges it onto its own main, runs the check once on the merged tree, pushes GitHub (the saved copy) and answers with one verdict; no PR, no rebase turn. A change to a workflow, CODEOWNERS or a guard or secrets-policy path stays a PR (a second reader).
- Check: `go test ./...`, so the packages that import a changed one run too (Go's test cache answers the rest); about 15 CPU-s and 11 s wall cold.
- After a landing GitHub sees an owner push to `main`: `ci` (the repo contract's go workflow) and `readme` run as after a merge. The image and the release are built on a `v*` tag, not on a push, so a landing publishes nothing; the homelab pin follows the tag.
- `land_gate` is `ci`; `outsider` is an API probe and does not trip the breaker.
