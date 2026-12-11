# Kevin's Vault (web app)

This is the fixed-domain browser vault and Cloudflare Worker. **Do not deploy as part of this change.** The existing live deployment remains unchanged until the parent deploys the updated app and applies migration `0002_vault_state.sql` remotely. The local Python operator/claim CLI is managed separately; no local private keys or scripts belong in this app or its static assets.

## D1 contract for the operator

Migration `0001_init.sql` has `submissions(receipt TEXT PRIMARY KEY NOT NULL, ciphertext TEXT NOT NULL, wrapped_key TEXT NOT NULL, iv TEXT NOT NULL, expires_at INTEGER NOT NULL)` and index `submissions_expires_at`. Migration `0002_vault_state.sql` creates `vault_state(id INTEGER PRIMARY KEY CHECK(id = 1), public_jwk TEXT, session_id TEXT, active_until INTEGER NOT NULL DEFAULT 0)` and seeds `(1, NULL, NULL, 0)`, **disabled**.

The operator activates/rotates by updating the one row (`WHERE id = 1`) with a JSON-encoded **public RSA-3072 JWK** in `public_jwk`, a new unpredictable nonempty session identifier (up to 256 characters) in `session_id`, and a Unix-seconds `active_until` in the future. The browser imports the JWK for RSA-OAEP with SHA-256; the matching private key must remain local to the operator. Disable by setting `active_until = 0` (and optionally clearing the JWK and session). Rotate all three fields in one update. A rotated session invalidates pending submissions but **does not invalidate previously issued receipts**. Do not put the JWK or private key in `public/` or logs. The Worker checks `active_until > unixepoch()` inside the insert statement, not only in the browser.

## HTTP contract

All responses have `Cache-Control: no-store` and CSP headers. `GET /api/key` returns `{ "key": <public JWK object>, "sessionId": <string> }` only while active; otherwise 403. Legacy `/key.json` returns 404. The browser accepts a credential ID like `github/pat` (at most 100 characters, matching `/^[a-z][a-z0-9_-]*(\/[a-z][a-z0-9_-]*){1,3}$/`) separately from its value. It encrypts the UTF-8 bytes of `JSON.stringify({id,value})` (maximum 8192 bytes) with a fresh AES-256-GCM key and 12-byte IV, and RSA-OAEP-SHA256-encrypts the raw AES key using the current public key.

`POST /api/submit` accepts **only** `{receipt, sessionId, ciphertext, wrappedKey, iv}`. `receipt` is 32 random bytes, unpadded base64url; `ciphertext` and `iv` are canonical base64 (ciphertext includes the 16-byte GCM tag); `wrappedKey` is canonical base64 of 384 bytes for RSA-3072. ID and value must **never** appear in the request outside ciphertext. An active matching session inserts with a 15-minute expiration and returns 201 `{receipt, expiresAt}` (ISO timestamp). Disabled, expired or mismatched sessions return 403; duplicate receipts return 409. The server cannot verify plaintext format/ID because it has no private key. `GET /api/claim/:receipt` atomically deletes and returns `{ciphertext, wrappedKey, iv}` once, until expiration, **even when the vault is disabled or rotated**; otherwise 404. The scheduled cron deletes expired submissions every five minutes. Anyone with a receipt can consume it, so keep receipts private; never paste the credential value into a conversation.

Build locally with `npm run build`. The static build must not include `key.json`. No deployment is performed by the build.
