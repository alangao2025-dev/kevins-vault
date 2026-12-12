-- V2 stage 2: on-demand entry requests (docs/保险箱工具方案-V2.md §4.5).
-- One row per `vault request`; the browser submits ciphertext with a one-time entry
-- token (only its SHA-256 is stored). The local CLI reads/clears ciphertext directly
-- through the D1 API; the Worker exposes no claim endpoint for this table.
CREATE TABLE requests (
  id TEXT PRIMARY KEY NOT NULL,
  name TEXT NOT NULL,
  type TEXT NOT NULL CHECK (type IN ('single', 'fields')),
  fields TEXT,
  old_fields TEXT,
  action TEXT NOT NULL CHECK (action IN ('add', 'replace')),
  purpose TEXT NOT NULL CHECK (length(purpose) BETWEEN 1 AND 200),
  requester TEXT CHECK (requester IS NULL OR length(requester) <= 100),
  public_jwk TEXT NOT NULL,
  entry_digest TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'submitted', 'done', 'expired', 'cancelled', 'locked')),
  attempts INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  submitted_at INTEGER,
  ciphertext TEXT,
  wrapped_key TEXT,
  iv TEXT,
  confirm_replace INTEGER,
  CHECK (expires_at - created_at BETWEEN 300 AND 1800),
  CHECK ((type = 'single' AND fields IS NULL) OR (type = 'fields' AND fields IS NOT NULL))
);
-- At most one in-progress request per credential name.
CREATE UNIQUE INDEX requests_active_name ON requests(name) WHERE status IN ('pending', 'submitted');
CREATE INDEX requests_status_expiry ON requests(status, expires_at);
