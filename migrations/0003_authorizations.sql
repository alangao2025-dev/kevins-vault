-- Existing submissions remain claimable only by their legacy receipts; new writes require authorization.
CREATE TABLE authorizations (
  id TEXT PRIMARY KEY NOT NULL,
  session_id TEXT NOT NULL,
  name TEXT NOT NULL,
  action TEXT NOT NULL CHECK(action IN ('add','modify')),
  digest TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  revoked INTEGER NOT NULL DEFAULT 0,
  consumed INTEGER NOT NULL DEFAULT 0
);
ALTER TABLE submissions ADD COLUMN authorization_id TEXT;
CREATE UNIQUE INDEX submissions_one_authorization ON submissions(authorization_id);
CREATE INDEX authorizations_expiry ON authorizations(expires_at);
CREATE TABLE submission_limits (client_hash TEXT NOT NULL, minute INTEGER NOT NULL, hits INTEGER NOT NULL, PRIMARY KEY(client_hash, minute));
CREATE TRIGGER submissions_consume_authorization AFTER INSERT ON submissions
WHEN NEW.authorization_id IS NOT NULL BEGIN
  UPDATE authorizations SET consumed = 1 WHERE id = NEW.authorization_id;
END;
