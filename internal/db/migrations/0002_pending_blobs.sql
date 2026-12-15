-- The bytes of small messages that came in and are not in the blob store yet. A message is
-- safe with the commit that adds it: one write to the disk, which MariaDB shares between
-- the connections that commit at the same time. The worker moves the bytes to the blob
-- store, many at once.

CREATE TABLE IF NOT EXISTS pending_blobs (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  hash BINARY(32) NOT NULL,
  data LONGBLOB NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY pending_blobs_hash (hash),
  CONSTRAINT pending_blobs_blob_fk FOREIGN KEY (hash) REFERENCES blobs (hash) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
