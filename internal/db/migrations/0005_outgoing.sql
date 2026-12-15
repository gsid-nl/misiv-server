-- Mail that goes out: what there is to send, to whom, and how far that is. LessorMQ only
-- says which server tries which delivery when, with the id of the delivery. What it would
-- lose is found here again.

-- The keys a domain signs its mail with (DKIM). DNS has the public half, at
-- <selector>._domainkey.<domain>.
CREATE TABLE IF NOT EXISTS dkim_keys (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  domain_id BIGINT UNSIGNED NOT NULL,
  selector VARCHAR(63) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  -- PKCS #8, RSA or Ed25519.
  private_key VARBINARY(4096) NOT NULL,
  created_at DATETIME(3) NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY dkim_keys_selector (domain_id, selector),
  CONSTRAINT dkim_keys_domain_fk FOREIGN KEY (domain_id) REFERENCES domains (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- A message to send. It stays for a while after everything is done.
CREATE TABLE IF NOT EXISTS outgoing (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  -- NULL is the server itself: a message that says another one was not delivered.
  account_id BIGINT UNSIGNED NULL,
  -- NULL once everything is done: then the bytes are not needed any more.
  blob_hash BINARY(32) NULL,
  -- Of header and blob together.
  size BIGINT UNSIGNED NOT NULL,
  -- What goes before the bytes of the blob: the signatures, and the fields this server adds.
  header BLOB NOT NULL,
  -- MAIL FROM, empty for a message nobody must answer automatically.
  sender VARCHAR(320) NOT NULL,
  -- Bits: 1 the header or an address has characters outside ASCII (SMTPUTF8), 2 the body has
  -- (8BITMIME), 4 a bounce must not have the body (RET=HDRS).
  flags SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  -- ENVID of the sender, for a bounce.
  envelope_id VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
  created_at DATETIME(3) NOT NULL,
  -- Not before.
  send_at DATETIME(3) NOT NULL,
  -- When everything was done.
  finished_at DATETIME(3) NULL,
  PRIMARY KEY (id),
  KEY outgoing_account (account_id, created_at),
  KEY outgoing_finished (finished_at),
  KEY outgoing_blob (blob_hash),
  CONSTRAINT outgoing_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id),
  CONSTRAINT outgoing_blob_fk FOREIGN KEY (blob_hash) REFERENCES blobs (hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- A message for one domain: what is tried at once, and again later.
CREATE TABLE IF NOT EXISTS deliveries (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  outgoing_id BIGINT UNSIGNED NOT NULL,
  domain VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  attempts SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  -- NULL: nothing left to do.
  next_attempt_at DATETIME(3) NULL,
  -- When to look whether LessorMQ still has it; NULL as above.
  check_at DATETIME(3) NULL,
  PRIMARY KEY (id),
  UNIQUE KEY deliveries_domain (outgoing_id, domain),
  KEY deliveries_check (check_at),
  CONSTRAINT deliveries_outgoing_fk FOREIGN KEY (outgoing_id) REFERENCES outgoing (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS recipients (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  delivery_id BIGINT UNSIGNED NOT NULL,
  address VARCHAR(320) NOT NULL,
  -- 0 waiting, 1 delivered, 2 failed, 3 canceled.
  state TINYINT UNSIGNED NOT NULL DEFAULT 0,
  -- The last answer, and the server that gave it.
  reply VARCHAR(1000) NOT NULL DEFAULT '',
  server VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
  -- What the sender wants to hear (NOTIFY), as bits: 1 success, 2 failure, 4 delay.
  notify TINYINT UNSIGNED NOT NULL DEFAULT 2,
  -- ORCPT: the address the sender used first, such as rfc822;ada@example.com.
  original VARCHAR(500) NOT NULL DEFAULT '',
  PRIMARY KEY (id),
  KEY recipients_delivery (delivery_id),
  CONSTRAINT recipients_delivery_fk FOREIGN KEY (delivery_id) REFERENCES deliveries (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- What domains say about encryption when they receive mail (MTA-STS, RFC 8461). It counts
-- until it expires, also when somebody in between hides it.
CREATE TABLE IF NOT EXISTS mta_sts_policies (
  domain VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  -- The id in DNS the policy was fetched for.
  policy_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  -- The policy as the domain has it.
  policy TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  expires_at DATETIME(3) NOT NULL,
  PRIMARY KEY (domain),
  KEY mta_sts_policies_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
