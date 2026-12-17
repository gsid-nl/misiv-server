-- What the server did, in numbers (see package stats). stat_minutes has all domains together, for
-- every minute; stat_days has every day, for all domains together (domain '') and for each domain
-- here. Each process adds what it counted, so the rows are the sum of all of them.
CREATE TABLE IF NOT EXISTS stat_minutes (
  minute DATETIME NOT NULL,
  name VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  count BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (minute, name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS stat_days (
  day DATE NOT NULL,
  domain VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  name VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  count BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (day, domain, name),
  KEY stat_days_domain (domain, day)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
