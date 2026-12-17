-- Numbers that are given out before their row is there. A message to send goes to the queue
-- folder first, and its sender (a JMAP client) gets its number at once; the role queue adds the
-- row with it later. Every server takes a block of numbers at a time, and next is the first that
-- nobody has. Every row of outgoing gets its number this way.

CREATE TABLE IF NOT EXISTS sequences (
  name VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  next BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

INSERT IGNORE INTO sequences (name, next) SELECT 'outgoing', COALESCE(MAX(id), 0) + 1 FROM outgoing;
