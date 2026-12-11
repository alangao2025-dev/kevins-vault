CREATE TABLE submissions (
  receipt TEXT PRIMARY KEY NOT NULL,
  ciphertext TEXT NOT NULL,
  wrapped_key TEXT NOT NULL,
  iv TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX submissions_expires_at ON submissions (expires_at);
