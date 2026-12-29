-- Atomic per-window protective budgets; scopes are not exposed to mailbox clients.
CREATE TABLE rate_buckets (
  scope TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL CHECK (used >= 0),
  PRIMARY KEY(scope, window_start)
) STRICT;
CREATE INDEX rate_buckets_expiry ON rate_buckets(expires_at);
ALTER TABLE outbox ADD COLUMN actor_issuer TEXT;
ALTER TABLE outbox ADD COLUMN actor_subject TEXT;
ALTER TABLE outbox ADD COLUMN dispatched_by_issuer TEXT;
ALTER TABLE outbox ADD COLUMN dispatched_by_subject TEXT;
