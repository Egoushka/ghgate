# Changelog


## v1.2.1 (2026-12-27)

### Fixes
- **proxy:** Stricter reading of GraphQL requests, and schema questions for limited clients



## v1.2.0 (2026-12-27)

### Features
- **proxy:** Report bytes saved and bypass reasons in stats



## v1.1.2 (2026-12-26)

### Fixes
- **proxy:** Keep the user credential off restricted clients
- **proxy:** Next-page links name the repository

### Other
- The check is go test ./..., so importers of a changed package run
- Use neutral addresses in tests



## v1.1.1 (2026-12-26)

### Fixes
- **proxy:** Narrow tokens by client and tighten request parsing



## v1.1.0 (2026-12-25)

### Features
- **proxy:** Let a bound client create private repositories



## v1.0.1 (2026-12-20)

### Fixes
- **proxy:** Scope limited clients GraphQL by repository and node id

### Other
- **readme:** Rewrite in the README-kit layout with verified claims (#32)



## v1.0.0 (2026-12-16)

### Other
- Caller of the repo contract's reusable go workflow (replaces the hand-written ci.yml) (#30)
- How this repo lands through the landing service
- **cli:** Hold the verb and admin route lists as the public surface (1.0 rule)


