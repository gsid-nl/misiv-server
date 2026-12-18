-- Segments in object storage (internal/segstore, docs/mailstore.md): a sealed segment is copied
-- there, and its file on the local disk is a cache from then on.
ALTER TABLE segments
  ADD COLUMN remote_at DATETIME(3) NULL;

-- Segments that were removed, whose copy in object storage still has to go: a while later, so
-- that who read their place before goes on reading.
CREATE TABLE IF NOT EXISTS segment_removals (
  segment_id BIGINT UNSIGNED NOT NULL,
  account_id BIGINT UNSIGNED NOT NULL,
  removed_at DATETIME(3) NOT NULL,
  PRIMARY KEY (segment_id),
  KEY segment_removals_at (removed_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
