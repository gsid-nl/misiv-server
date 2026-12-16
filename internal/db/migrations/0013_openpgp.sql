-- The public OpenPGP keys of addresses, which the server gives to whoever wants to write to them
-- (Web Key Directory).
CREATE TABLE IF NOT EXISTS openpgp_keys (
  domain_id BIGINT UNSIGNED NOT NULL,
  local_part VARCHAR(64) NOT NULL,
  -- SHA-1 of the local part: the name others ask for the key by.
  hash BINARY(20) NOT NULL,
  -- The key as it goes out: in binary, with only this address in it.
  content MEDIUMBLOB NOT NULL,
  fingerprint VARBINARY(32) NOT NULL,
  changed_at DATETIME(3) NOT NULL,
  PRIMARY KEY (domain_id, local_part),
  KEY openpgp_keys_hash (domain_id, hash),
  CONSTRAINT openpgp_keys_address_fk FOREIGN KEY (domain_id, local_part) REFERENCES addresses (domain_id, local_part) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
