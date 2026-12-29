-- Design draft only. Do not apply to a deployed D1 database.
PRAGMA foreign_keys = ON;
CREATE TABLE mailboxes (
  id TEXT PRIMARY KEY,
  address TEXT NOT NULL COLLATE NOCASE UNIQUE,
  display_name TEXT NOT NULL DEFAULT '',
  inbound_enabled INTEGER NOT NULL DEFAULT 0 CHECK (inbound_enabled IN (0,1)),
  outbound_enabled INTEGER NOT NULL DEFAULT 0 CHECK (outbound_enabled IN (0,1)),
  created_at INTEGER NOT NULL
) STRICT;
CREATE TABLE mailbox_members (
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id),
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('read','write','admin')),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (mailbox_id, issuer, subject)
) STRICT;
CREATE INDEX member_by_subject ON mailbox_members(issuer, subject);
CREATE TABLE threads (
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id),
  id TEXT NOT NULL,
  subject TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (mailbox_id, id)
) STRICT;
CREATE TABLE messages (
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id),
  id TEXT NOT NULL,
  thread_id TEXT,
  direction TEXT NOT NULL CHECK (direction IN ('inbound','outbound')),
  folder TEXT NOT NULL CHECK (folder IN ('inbox','sent','drafts','archive','spam','trash')),
  previous_folder TEXT CHECK (previous_folder IN ('inbox','sent','drafts','archive','spam')),
  subject TEXT NOT NULL DEFAULT '',
  preview TEXT NOT NULL DEFAULT '',
  sender TEXT NOT NULL DEFAULT '',
  recipients_json TEXT NOT NULL DEFAULT '[]',
  reply_to_json TEXT NOT NULL DEFAULT '[]',
  internet_message_id TEXT,
  reply_message_id TEXT,
  references_json TEXT NOT NULL DEFAULT '[]',
  envelope_sender TEXT,
  auth_result TEXT,
  received_or_sent_at INTEGER NOT NULL,
  unread INTEGER NOT NULL DEFAULT 0 CHECK (unread IN (0,1)),
  starred INTEGER NOT NULL DEFAULT 0 CHECK (starred IN (0,1)),
  raw_key TEXT UNIQUE,
  body_key TEXT UNIQUE,
  version INTEGER NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (mailbox_id, id),
  FOREIGN KEY (mailbox_id, thread_id) REFERENCES threads(mailbox_id, id)
) STRICT;
CREATE INDEX message_folder_time ON messages(mailbox_id, folder, received_or_sent_at DESC, id DESC);
CREATE INDEX message_unread ON messages(mailbox_id, folder, unread);
CREATE INDEX message_starred ON messages(mailbox_id, starred, received_or_sent_at DESC, id DESC);
CREATE INDEX message_thread ON messages(mailbox_id, thread_id, received_or_sent_at, id);
CREATE INDEX internet_id_lookup ON messages(mailbox_id, internet_message_id);
CREATE TABLE attachments (
  mailbox_id TEXT NOT NULL,
  id TEXT NOT NULL,
  message_id TEXT NOT NULL,
  filename TEXT NOT NULL,
  content_type TEXT NOT NULL,
  content_id TEXT,
  bytes INTEGER NOT NULL CHECK (bytes >= 0),
  object_key TEXT NOT NULL UNIQUE,
  PRIMARY KEY (mailbox_id, id),
  FOREIGN KEY (mailbox_id, message_id) REFERENCES messages(mailbox_id, id)
) STRICT;
CREATE INDEX attachment_message ON attachments(mailbox_id, message_id);
CREATE TABLE ingress (
  mailbox_id TEXT NOT NULL REFERENCES mailboxes(id),
  id TEXT NOT NULL,
  envelope_sender TEXT NOT NULL,
  raw_key TEXT NOT NULL UNIQUE,
  raw_bytes INTEGER NOT NULL CHECK (raw_bytes >= 0 AND raw_bytes <= 26214400),
  state TEXT NOT NULL CHECK (state IN ('pending','stored','parsing','indexed','failed','possible_duplicate')),
  message_id TEXT,
  stable_fingerprint TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  retry_after INTEGER,
  lease_until INTEGER,
  lease_token TEXT,
  failure_code TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (mailbox_id, id),
  FOREIGN KEY (mailbox_id, message_id) REFERENCES messages(mailbox_id, id)
) STRICT;
CREATE INDEX ingress_pending ON ingress(state, retry_after, created_at);
-- fingerprint is a hint, not a permanent unique identity; same IDs can be reused.
CREATE INDEX ingress_fingerprint ON ingress(mailbox_id, stable_fingerprint);
CREATE TABLE outbox (
  mailbox_id TEXT NOT NULL,
  id TEXT NOT NULL,
  message_id TEXT NOT NULL,
  request_key TEXT NOT NULL UNIQUE,
  payload_key TEXT NOT NULL UNIQUE,
  payload_digest TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending','sending','accepted','unknown','failed','delivered','bounced','complained')),
  provider_id TEXT UNIQUE,
  attempts INTEGER NOT NULL DEFAULT 0,
  retry_after INTEGER,
  lease_until INTEGER,
  lease_token TEXT,
  idempotency_expires_at INTEGER,
  failure_code TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (mailbox_id, id),
  UNIQUE (mailbox_id, message_id),
  FOREIGN KEY (mailbox_id, message_id) REFERENCES messages(mailbox_id, id)
) STRICT;
CREATE INDEX outbox_pending ON outbox(state, retry_after, created_at);
