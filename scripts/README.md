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
