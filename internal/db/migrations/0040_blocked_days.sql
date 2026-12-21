-- The mail that was refused or went to Junk for everybody as spam, per day: for which domain here,
-- why, from which server and from which sender domain. To find mail that should have come in.
CREATE TABLE IF NOT EXISTS blocked_days (
  day DATE NOT NULL,
  -- The domain here of a recipient, lower case, or empty when it is not one here.
  to_domain VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  -- What happened and why, such as refused blocklist zen.spamhaus.org, refused dmarc or junk filter.
  reason VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  -- The IP address of the server that brought it.
  ip VARCHAR(45) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  -- The domain of the envelope sender, lower case, or empty for a bounce.
  from_domain VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  count BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (day, to_domain, reason, ip, from_domain),
  KEY blocked_days_ip (ip, day),
  KEY blocked_days_from (from_domain, day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
