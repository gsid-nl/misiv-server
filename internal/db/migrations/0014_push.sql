-- The devices that want to hear when something changes in an account (PushSubscription in JMAP).
CREATE TABLE IF NOT EXISTS push_subscriptions (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  account_id BIGINT UNSIGNED NOT NULL,
  device_client_id VARCHAR(255) NOT NULL,
  -- Where its push service takes messages. Whoever knows this can send to the device.
  url VARCHAR(2048) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  -- What the messages are encrypted with; NULL is not at all.
  public_key VARBINARY(65) NULL,
  secret VARBINARY(16) NULL,
  -- The names of the types it wants to hear about, as JSON; NULL is all.
  types VARCHAR(2048) NULL,
  -- The device gets this code once, and nothing more until it gives it back.
  code VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  is_code_sent TINYINT(1) NOT NULL DEFAULT 0,
  is_verified TINYINT(1) NOT NULL DEFAULT 0,
  -- The MODSEQ of the account that the device knows of.
  told_modseq BIGINT UNSIGNED NOT NULL,
  -- Not before this time again: it just got something, or that failed, or a server is at it now.
  next_at DATETIME(3) NOT NULL,
  -- How many times in a row it failed.
  failures INT UNSIGNED NOT NULL DEFAULT 0,
  expires_at DATETIME(3) NOT NULL,
  created_at DATETIME(3) NOT NULL,
  PRIMARY KEY (id),
  KEY push_subscriptions_account (account_id),
  CONSTRAINT push_subscriptions_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
