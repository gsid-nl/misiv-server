-- What an account, or every account of a domain, does with spam. The one of an account wins over
-- the one of the domain that a message came to; the senders of both count.
CREATE TABLE IF NOT EXISTS spam_policies (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  -- One of the two.
  domain_id BIGINT UNSIGNED NULL,
  account_id BIGINT UNSIGNED NULL,
  -- junk: spam goes to Junk; refuse: it is refused when every recipient wants that.
  action VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'junk',
  -- lenient, normal or strict: how sure the filter that learns has to be.
  level VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT 'normal',
  PRIMARY KEY (id),
  UNIQUE KEY spam_policies_domain (domain_id),
  UNIQUE KEY spam_policies_account (account_id),
  CONSTRAINT spam_policies_domain_fk FOREIGN KEY (domain_id) REFERENCES domains (id) ON DELETE CASCADE,
  CONSTRAINT spam_policies_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The senders of a policy whose mail is always taken (allow = 1: never to Junk, when it is sure
-- that they wrote it) or never (allow = 0: refused). An address, or a domain with the ones under it.
CREATE TABLE IF NOT EXISTS spam_senders (
  policy_id BIGINT UNSIGNED NOT NULL,
  -- Lower case: ada@example.org or example.org.
  sender VARCHAR(320) NOT NULL,
  allow TINYINT(1) NOT NULL,
  PRIMARY KEY (policy_id, sender),
  CONSTRAINT spam_senders_policy_fk FOREIGN KEY (policy_id) REFERENCES spam_policies (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
