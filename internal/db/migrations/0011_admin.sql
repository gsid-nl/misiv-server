-- What a control panel needs to manage domains and accounts over HTTP.

-- Who may do that. The key itself is shown once, when it is made.
CREATE TABLE IF NOT EXISTS api_keys (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  -- For people, and for the log.
  name VARCHAR(64) NOT NULL,
  -- SHA-256 of the key, which is random and long, so that is enough.
  hash BINARY(32) NOT NULL,
  created_at DATETIME(3) NOT NULL,
  -- To about an hour; NULL is never.
  last_used_at DATETIME(3) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY api_keys_name (name),
  UNIQUE KEY api_keys_hash (hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

ALTER TABLE accounts
  -- 1: nobody can log in, with the password as it was for later. Mail still comes in.
  ADD COLUMN is_suspended TINYINT(1) NOT NULL DEFAULT 0,
  -- When it was removed. It has no addresses any more then, and the worker removes what is left.
  ADD COLUMN removed_at DATETIME(3) NULL,
  ADD KEY accounts_removed (removed_at);

ALTER TABLE dkim_keys
  -- 0: not yet, or not any more. A new key has to be in DNS before the first mail with it.
  ADD COLUMN signs TINYINT(1) NOT NULL DEFAULT 1;
