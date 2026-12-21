-- The mail programs that each account logged in with on a day, and how they connected. What a
-- program says it is: ID in IMAP, User-Agent in JMAP, User-Agent or X-Mailer in a message sent on
-- port 465 or 587. Empty is not known. No IP address is kept: only whether it was IPv4 or IPv6.
CREATE TABLE IF NOT EXISTS client_days (
  day DATE NOT NULL,
  account_id BIGINT UNSIGNED NOT NULL,
  -- imap, jmap, submission or managesieve.
  protocol VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  program VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  version VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  os VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  os_version VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  -- tls (from the start), starttls, or none. For JMAP behind a proxy, what the proxy said.
  security VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  -- 1.3, 1.2 and so on, or empty when it is not known, as behind a proxy.
  tls_version VARCHAR(8) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  -- 4 or 6.
  ip_version TINYINT UNSIGNED NOT NULL,
  logins BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (day, account_id, protocol, program, version, os, os_version, security, tls_version, ip_version),
  KEY client_days_account (account_id, day),
  CONSTRAINT client_days_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
