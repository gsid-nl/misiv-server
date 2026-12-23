-- What the server judged of each message that came in over SMTP, and the servers that it refused
-- for a blocklist before a message came: for the spam history in the admin API. It holds
-- addresses and subjects, so it is kept a short while: MISIV_SPAM_HISTORY_DAYS, 7 by default.
CREATE TABLE IF NOT EXISTS spam_history (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  at DATETIME(3) NOT NULL,
  -- The id of the message in the log, or empty when it was refused before it came.
  log_id VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  helo VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  -- The name of the server in DNS, unknown when it has none, or empty when it was not asked.
  host VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  -- TLS 1.3 and so on, or empty without encryption.
  tls VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  -- The envelope sender, empty for a bounce, and its domain in lower case.
  mail_from VARCHAR(320) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  from_domain VARCHAR(253) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  -- The address and the name in From, the subject and the Message-ID, shortened.
  author VARCHAR(320) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  author_name VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  subject VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  message_id VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  size BIGINT UNSIGNED NOT NULL,
  -- What SPF, DKIM (domain=result, one per line), DMARC and ARC said.
  spf VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  dkim VARCHAR(1000) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  dmarc VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  arc VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  -- inbox, junk (for one recipient or more), refused or deferred.
  outcome VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  -- Why, one per line: such as blocklist zen.spamhaus.org, DMARC, filter, new domain, or the
  -- answer of a refusal.
  reasons TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  -- What the other spam filter said, and the domain of the sender with its age when it is young.
  filter VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  young VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  -- Which address sent it on to where, one per line.
  forwarded TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  -- How long it took from the end of the message to the answer.
  milliseconds INT UNSIGNED NOT NULL,
  PRIMARY KEY (id),
  KEY spam_history_at (at),
  KEY spam_history_ip (ip, at),
  KEY spam_history_from (from_domain, at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The recipients of a message in the spam history, and what became of it for each.
CREATE TABLE IF NOT EXISTS spam_history_to (
  history_id BIGINT UNSIGNED NOT NULL,
  address VARCHAR(320) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  -- In lower case.
  domain VARCHAR(253) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  -- inbox, junk, forwarded, refused or deferred.
  outcome VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  -- How sure the own filter of the recipient was that it is spam, or NULL without one.
  score DOUBLE NULL,
  PRIMARY KEY (history_id, address),
  KEY spam_history_to_domain (domain, history_id),
  CONSTRAINT spam_history_to_fk FOREIGN KEY (history_id) REFERENCES spam_history (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
