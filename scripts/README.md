# Local vault operator

Requires Python 3 with `cryptography` installed, the deployed Worker, and the remote `0001_init.sql` and `0002_vault_state.sql` migrations. This directory is operator code only; do not publish it as a static asset or deploy the web app as part of running it.

By default, `run.sh` uses the existing site-builder credentials at `/root/.config/site-builder/config` (owner-only). To use separate credentials, provide an owner-only shell config via `KEVINS_VAULT_CONFIG` (mode `0600`):

```sh
CLOUDFLARE_API_TOKEN='...'
CLOUDFLARE_ACCOUNT_ID='...'
```

`run.sh` sources the selected config if present, then exports the variables. Alternatively set both environment variables yourself. The token needs D1 read/write access to the account. The CLI lists D1 databases to find `kevins-vault` and never needs a hard-coded UUID.

```sh
./scripts/run.sh status
./scripts/run.sh open
./scripts/run.sh issue daily-note add
./scripts/run.sh reissue daily-note add
./scripts/run.sh claim RECEIPT daily-note add
# For an explicitly user-approved change to an existing item:
./scripts/run.sh issue daily-note modify --approve-existing
./scripts/run.sh claim RECEIPT daily-note modify --approve-existing
./scripts/run.sh close
python3 -m py_compile scripts/vault.py
```

Run from the project root, or invoke `run.sh` by absolute path. `open` requires an inactive vault with no nonexpired unclaimed submissions. It generates a new RSA-3072 key and publishes its public JWK for 30 minutes. `issue`/`reissue` require the vault to be active and the local target to match the proposed action. A code lasts at most five minutes and authorizes exactly one successful submit. `reissue` revokes an unconsumed code for the same name/action. Deliver printed codes **only in the trusted user conversation**, never in shell history, ticket logs or public channels. `claim` requires the exact normalized name and action; it consumes the receipt at the Worker, decrypts locally, verifies encrypted and server bindings, then writes only the raw value to `/root/.local/share/kevins-vault/secrets/<id>.secret` (owner-only directories and file). `add` uses no-clobber creation; `modify` requires an existing owner-owned regular file and explicit `--approve-existing` both on issue and claim, only after the user confirms the specific name and action. Do not use the flag as blanket approval. It never prints the value. **A claim is irreversibly consumed even if decryption or the local write fails.** Keep the private key available until all receipts are claimed; do not rotate, close, or delete it while submissions remain. `close` refuses if nonexpired submissions remain, disables the vault, deletes `private.pem`, and retains saved secrets. An expired session may still have claimable receipts; claim them before opening again. Avoid running simultaneous operator commands; an external D1 administrator or simultaneous CLI can race local key updates. Back up saved secrets securely if needed.

Errors are deliberately generic; neither HTTP bodies nor decrypted values are logged. Keys and secrets stay outside the repository under `/root/.local/share/kevins-vault/`. Do not commit credentials, private keys, or secret files.

## V2 stage 1: local storage and `vault run`

See `docs/保险箱工具方案-V2.md` (§2, §3, §5, §10.1) in the BOT-Test workspace. Purely local, no network. Every command prints one JSON line (`{"ok":true,...}` / `{"ok":false,"error":CODE,"message":...}`); exit codes: 2 bad args, 3 not found, 4 conflict, 6 allowlist refusal, 8 local write/corrupt.

```sh
./scripts/run.sh run --env NOTE=demo/note -- python3 job.py          # value only in the child env, output redacted
./scripts/run.sh run --file F=mail/163:password --json -- ./job.sh   # private temp file under /dev/shm, deleted afterwards
./scripts/run.sh list [--prefix mail/]
./scripts/run.sh delete NAME --reason "用户：..."                    # only on explicit user instruction
./scripts/run.sh allow NAME --cmd python3 --reason "..." | --clear --reason "..."
./scripts/run.sh allowlist on|off --reason "..." ; ./scripts/run.sh allowlist status
./scripts/run.sh audit [--name NAME] [--since 2026-12-12] [--limit 50]
./scripts/run.sh gc
python3 scripts/test_v2_local.py -v   # L1-L35, uses a temporary VAULT_HOME only
```

There is deliberately no get/show/export/set command. Values are written only through `vault.write_item()` (the phase-2 claimer); `VAULT_HOME` overrides the data directory for tests. `run` never uses a shell, strips `CLOUDFLARE_*` and `KEVINS_VAULT_CONFIG` from the child environment, redacts every field value of every referenced item (plus Base64/URL-safe Base64/URL-encoding/hex/JSON-escape variants and multi-line lines of 8+ chars) in stdout and stderr, kills the whole process group on `--timeout` (exit 124) and removes temp files on exit, error, timeout and SIGINT/SIGTERM/SIGHUP.

## V2 stage 2: on-demand entry (`request`)

See `docs/保险箱工具方案-V2.md` §4 and §8. Needs migration `0004_requests.sql` and the Worker with `/api/r/view` + `/api/r/submit` deployed (not yet deployed — deployment needs separate user approval).

```sh
./scripts/run.sh request github/pat --purpose "给仓库开 PR 用"                          # single value
./scripts/run.sh request mail/163 --purpose "..." --field username --field password    # multi-field (2–10 fields)
./scripts/run.sh request mail/163 --purpose "..." --replace --field username --field password [--ttl 5-30] [--requester NAME]
./scripts/run.sh request NAME --purpose "..." --wait [--timeout SEC]   # prints the request line, then a second line with the result
./scripts/run.sh status REQUEST_ID      # pending/submitted/saved/expired/cancelled/locked/failed (+error); exit 0
./scripts/run.sh wait REQUEST_ID [--timeout SEC]   # exit 0 saved; 5 expired/cancelled/locked/WAIT_TIMEOUT; 8/4 failed
./scripts/run.sh cancel REQUEST_ID      # link dies immediately; also allowed for a failed claim
./scripts/run.sh resume REQUEST_ID      # retry a failed/stopped claim (within 15 min of submit)
python3 scripts/test_v2_request.py -v      # offline SQL + CLI (SQLite stands in for D1)
python3 scripts/test_v2_e2e_local.py -v    # wrangler dev --local end-to-end, temporary local D1
```

- `request` makes an RSA-3072 key per request (`requests/<id>/key.pem`, 600, dir 700), stores only the SHA-256 of the 32-byte entry token in D1, and returns the link `https://kevins-vault.accrepo.com/r#<id>.<token>` (the token is never stored locally). It then starts a detached claimer (`vault _poll <id>`).
- The claimer polls D1 directly (2 s, after 30 s every 5 s; no claim endpoint exists), decrypts, checks the binding (`request_id`/`name`/`action`, `confirm_replace` for replace) and the exact field set (no missing, extra or empty values), writes through `write_item()` (add = no-clobber, replace = whole item), and **only after the write and fsync succeed** clears the ciphertext and marks the row `done`. Any failure leaves the cloud ciphertext in place (`failed` + `DECRYPT`/`BINDING`/`FIELDS_MISMATCH`/`CONFLICT`/`WRITE`) and keeps the key for `resume`. If cleanup fails after saving: `saved` + `CLOUD_CLEANUP_PENDING` (cron clears within 15 min).
- The key file is deleted when the request ends (saved/expired/cancelled/locked); for `failed` it is kept for `resume` until 15 minutes after expiry, then `gc` (run by every command) deletes it.
- `status` with no argument is still the legacy vault status.
- Test-only environment: `VAULT_D1_SQLITE=<sqlite file>` replaces the D1 HTTP API (unit tests, or miniflare's local D1 file); `VAULT_BASE_URL=http://localhost:PORT` changes the link base; `VAULT_POLL_INTERVAL` (seconds) and `VAULT_NO_POLLER=1` control the claimer. Never set these in production use.
