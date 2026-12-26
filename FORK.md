# Fork notes
(authored by agents unless marked 🧑)

Upstream: https://github.com/router-for-me/CLIProxyAPI
Tracking upstream release tag `v8.0.68`, commit `42f9adb9acd35b936e2d9fbc68356c9925987a73`.
Our changes sit as commits on top of that tag (branch `effective-priority`); to sync, rebase onto a newer upstream tag and update this file.
Previous base: `v8.0.67` (branch `backup-pre-8.0.68`); before that `v8.0.22` (kept as tag `fork-v8.0.22`).

Our changes:
- Effective priority: configured `priority` + a quota bonus fetched every minute from the local quota cache (`127.0.0.1:18319/eff`). See `sdk/cliproxy/auth/effective_priority.go`.
- `X-CPA-Pin-Account` request header pins a request to one account, with no fallback. See `sdk/cliproxy/auth/pin_header.go`.
- Low memory: a request is kept once instead of about 7 times, and dropped when the first event of the reply is out.
  - Read once at its exact size and shared read-only with the error log (`ReadShared`, `RecordSharedRequest`); changes always go to a new buffer.
  - After the first event it can not be resent, so handler, conductor, executor and HTTP client let go of it (`releaseRequestBodies`, `NewReleasableRequest`).
    Cost: the error log of a reply that breaks off midway says that the request was not kept. Refused requests are still logged in full.
  - At most 4 requests at a time are rewritten for the provider (`AcquirePreparationSlot`), because rewriting needs several times their size; a burst waits up to about 1 s longer.
    With plugins or Home mode, which we do not use, look at this first: a plugin that asks the proxy itself, or a slow remote store, would hold the 4 turns.
    After 10 s without a turn a request goes on anyway and logs a warning (`request preparation slots were taken`), so stuck work can not stop the proxy; look for that line if memory is high.
  - Signing hashes the pieces of the body and writes its 5 digits in place (`signAnthropicMessagesBodyInPlace`).
  - Run it with `GOGC=50 GOMEMLIMIT=200MiB GOMAXPROCS=8` and `server.response-compression.enabled: false`: each compressed reply needs an encoder of 1 MB or more.
    Do not set a limit near the real need: 64 MiB made a burst cost 3 to 5 times the processor time.
  - Rejected: a rewrite in Rust. It would save about 30-40 MB more when idle, but we would have to follow every upstream change by hand.
  - Measure again with `membench/`: `cd membench && go build && ./membench -bin PROXY -out DIR` replays our load against a stand-in provider and prints memory, processor time and added delay;
    `-refuse` tests resending; `python3 compare.py DIR_A DIR_B` shows whether the provider and the clients got the same bytes from 2 versions.
