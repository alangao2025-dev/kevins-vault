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
./scripts/run.sh claim RECEIPT
./scripts/run.sh close
python3 -m py_compile scripts/vault.py
```

Run from the project root, or invoke `run.sh` by absolute path. `open` requires an inactive vault with no nonexpired unclaimed submissions. It generates a new RSA-3072 key and publishes its public JWK for 30 minutes. `claim` consumes the one-time receipt at the Worker, decrypts locally, and atomically writes only the raw value to `/root/.local/share/kevins-vault/secrets/<id>.secret` (owner-only directories and file). It never prints the value. **A claim is irreversibly consumed even if decryption or the local write fails.** Keep the private key available until all receipts are claimed; do not rotate, close, or delete it while submissions remain. `close` refuses if nonexpired submissions remain, disables the vault, deletes `private.pem`, and retains saved secrets. An expired session may still have claimable receipts; claim them before opening again. Avoid running simultaneous operator commands; an external D1 administrator or simultaneous CLI can race local key updates. Back up saved secrets securely if needed.

Errors are deliberately generic; neither HTTP bodies nor decrypted values are logged. Keys and secrets stay outside the repository under `/root/.local/share/kevins-vault/`. Do not commit credentials, private keys, or secret files.
