-- What a mail client that uses JMAP knows about sending: as whom an account sends, and what
-- became of each message.

CREATE TABLE IF NOT EXISTS identities (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  account_id BIGINT UNSIGNED NOT NULL,
  name VARCHAR(255) NOT NULL DEFAULT '',
  email VARCHAR(320) NOT NULL,
  -- JSON lists of addresses for a client to fill in, or NULL.
  reply_to TEXT NULL,
  bcc TEXT NULL,
  text_signature TEXT NOT NULL,
  html_signature MEDIUMTEXT NOT NULL,
  created_modseq BIGINT UNSIGNED NOT NULL,
  modseq BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (id),
  KEY identities_modseq (account_id, modseq),
  CONSTRAINT identities_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- One for every address there is. A new address gets its own when it is added.
INSERT INTO identities (account_id, name, email, text_signature, html_signature, created_modseq, modseq)
  SELECT c.id, c.name, CONCAT(a.local_part, '@', d.name), '', '', GREATEST(c.modseq, 1), GREATEST(c.modseq, 1)
  FROM addresses a JOIN domains d ON d.id = a.domain_id JOIN accounts c ON c.id = a.account_id
  WHERE NOT EXISTS (SELECT 1 FROM identities i WHERE i.account_id = c.id)
  ORDER BY a.is_primary DESC, a.created_at;

-- A message of outgoing that a client sent with JMAP. A client can destroy it, which does not
-- change what happens to the message.
CREATE TABLE IF NOT EXISTS submissions (
  outgoing_id BIGINT UNSIGNED NOT NULL,
  account_id BIGINT UNSIGNED NOT NULL,
  identity_id BIGINT UNSIGNED NOT NULL,
  -- The message in the account, which can be gone by now.
  message_id BIGINT UNSIGNED NOT NULL,
  thread_id BIGINT UNSIGNED NOT NULL,
  -- JSON, as the client gave it.
  envelope MEDIUMTEXT NOT NULL,
  -- 1: the client took it back before it was sent.
  canceled TINYINT(1) NOT NULL DEFAULT 0,
  created_modseq BIGINT UNSIGNED NOT NULL,
  modseq BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (outgoing_id),
  KEY submissions_modseq (account_id, modseq),
  CONSTRAINT submissions_outgoing_fk FOREIGN KEY (outgoing_id) REFERENCES outgoing (id),
  CONSTRAINT submissions_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
