-- Addresses that send their mail on to others, here or at another server.

-- NULL is an address that nobody has here: it only forwards.
ALTER TABLE addresses
  MODIFY COLUMN account_id BIGINT UNSIGNED NULL;

-- 0: when the address forwards its mail, the account does not get a copy.
ALTER TABLE addresses
  ADD COLUMN keep_mail TINYINT(1) NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS forwards (
  domain_id BIGINT UNSIGNED NOT NULL,
  local_part VARCHAR(64) NOT NULL,
  -- Where it goes. The domain is in lower case ASCII, and there once more to compare it with
  -- those of this server.
  destination VARCHAR(320) NOT NULL,
  destination_domain VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  created_at DATETIME(3) NOT NULL,
  PRIMARY KEY (domain_id, local_part, destination),
  CONSTRAINT forwards_address_fk FOREIGN KEY (domain_id, local_part) REFERENCES addresses (domain_id, local_part) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- A forwarded message shares the bytes of the one in the mailboxes here, which starts with a
-- Return-Path that only those may have.
ALTER TABLE outgoing
  -- How many bytes at the start of the blob are left out.
  ADD COLUMN blob_offset INT UNSIGNED NOT NULL DEFAULT 0;

ALTER TABLE outgoing
  -- The address here that sends it on, empty for other messages. Then sender is the one it came
  -- with, and MAIL FROM is an address of this server that leads back to it (SRS).
  ADD COLUMN forwarded_for VARCHAR(320) NOT NULL DEFAULT '';

-- Keys that only this installation knows. They are made when they are first needed.
CREATE TABLE IF NOT EXISTS secrets (
  name VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  value VARBINARY(64) NOT NULL,
  created_at DATETIME(3) NOT NULL,
  PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
