# Fork notes
(authored by agents unless marked 🧑)

Upstream: https://github.com/router-for-me/CLIProxyAPI
Tracking upstream release tag `v8.0.68`, commit `42f9adb9acd35b936e2d9fbc68356c9925987a73`.
Our changes sit as commits on top of that tag (branch `effective-priority`); to sync, rebase onto a newer upstream tag and update this file.
Previous base: `v8.0.67` (branch `backup-pre-8.0.68`); before that `v8.0.22` (kept as tag `fork-v8.0.22`).

Our changes:
- Effective priority: configured `priority` + a quota bonus fetched every minute from the local quota cache (`127.0.0.1:18319/eff`). See `sdk/cliproxy/auth/effective_priority.go`.
- `X-CPA-Pin-Account` request header pins a request to one account, with no fallback. See `sdk/cliproxy/auth/pin_header.go`.
