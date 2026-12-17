-- Sieve scripts (RFC 5228) of an account. JMAP (RFC 9661) and ManageSieve (RFC 5804) change them,
-- and at most one of them is active: it runs for every message that comes in for the account.
CREATE TABLE IF NOT EXISTS sieve_scripts (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  account_id BIGINT UNSIGNED NOT NULL,
  name VARCHAR(512) NOT NULL,
  -- The SHA-256 of content: its blob ID in JMAP.
  hash BINARY(32) NOT NULL,
  content MEDIUMBLOB NOT NULL,
  is_active TINYINT(1) NOT NULL DEFAULT 0,
  created_modseq BIGINT UNSIGNED NOT NULL,
  modseq BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY sieve_scripts_name (account_id, name),
  CONSTRAINT sieve_scripts_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- What the duplicate test and the vacation action of a script remember, by a hash of a key,
-- until expires_at.
CREATE TABLE IF NOT EXISTS sieve_seen (
  account_id BIGINT UNSIGNED NOT NULL,
  hash BINARY(32) NOT NULL,
  expires_at DATETIME(3) NOT NULL,
  PRIMARY KEY (account_id, hash),
  KEY sieve_seen_expires (expires_at),
  CONSTRAINT sieve_seen_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- What a script wants sent about a message that came in: an answer while away, a notification,
-- or the message that tells the sender it was refused. The worker sends it and removes the row.
-- The message can be in no mailbox, so this keeps its blob. There are no foreign keys, as in
-- vacation_messages.
CREATE TABLE IF NOT EXISTS sieve_actions (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  account_id BIGINT UNSIGNED NOT NULL,
  blob_hash BINARY(32) NOT NULL,
  -- JSON: what to send, and the envelope of the message.
  action MEDIUMTEXT NOT NULL,
  created_at DATETIME(3) NOT NULL,
  PRIMARY KEY (id),
  KEY sieve_actions_blob (blob_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

ALTER TABLE accounts
  -- 1: a script of the account is active. The lookup of a recipient reads this, so mail for an
  -- account without one costs nothing more.
  ADD COLUMN has_sieve TINYINT(1) NOT NULL DEFAULT 0;
