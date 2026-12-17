-- The files of the queue folder that came in and are in the database. A file stays a moment after
-- that, and longer when the server stops before it is removed; then it is not taken in twice.
-- Rows go after a week.
CREATE TABLE IF NOT EXISTS queue_taken (
  name VARCHAR(64) NOT NULL,
  taken_at DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
  PRIMARY KEY (name),
  KEY taken_at (taken_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
