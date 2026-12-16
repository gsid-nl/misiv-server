-- How the encryption went of what this server sent, for the domains that ask for a report about it
-- once a day (RFC 8460). A row is what went the same way on a day, and detail_hash tells those
-- apart. send_at is when the report of that day goes, and later when it is tried again.
CREATE TABLE IF NOT EXISTS tls_results (
  day DATE NOT NULL,
  domain VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  detail_hash BINARY(32) NOT NULL,
  detail BLOB NOT NULL,
  sessions INT UNSIGNED NOT NULL,
  send_at DATETIME(3) NOT NULL,
  PRIMARY KEY (day, domain, detail_hash),
  KEY send_at (send_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
