-- A single runtime-controlled key/session. Deploying the migration leaves the vault disabled.
CREATE TABLE vault_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  public_jwk TEXT,
  session_id TEXT,
  active_until INTEGER NOT NULL DEFAULT 0
);
INSERT INTO vault_state (id, public_jwk, session_id, active_until) VALUES (1, NULL, NULL, 0);
