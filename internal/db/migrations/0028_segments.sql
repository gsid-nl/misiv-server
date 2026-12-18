-- Segments: large files of one account in <data>/store/ that keep the bytes of blobs, see
-- internal/segstore and docs/mailstore.md. Only used when MISIV_MAIL_STORE is segments.
CREATE TABLE IF NOT EXISTS segments (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  -- 0: blobs that were not stored for an account.
  account_id BIGINT UNSIGNED NOT NULL,
  -- The server that writes in it, until it is sealed.
  server VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  sealed TINYINT(1) NOT NULL DEFAULT 0,
  -- Its records up to here are safe. A server that opens it again cuts off what comes after.
  size BIGINT UNSIGNED NOT NULL,
  -- Bytes of records that were removed.
  dead BIGINT UNSIGNED NOT NULL DEFAULT 0,
  created_at DATETIME(3) NOT NULL,
  PRIMARY KEY (id),
  KEY segments_open (account_id, server, sealed)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Where the bytes of a blob are.
CREATE TABLE IF NOT EXISTS blob_locations (
  hash BINARY(32) NOT NULL,
  segment_id BIGINT UNSIGNED NOT NULL,
  -- Of the record in the segment.
  position BIGINT UNSIGNED NOT NULL,
  -- Of the record, with its header.
  length BIGINT UNSIGNED NOT NULL,
  -- Of the blob.
  size BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (hash),
  KEY blob_locations_segment (segment_id, position),
  CONSTRAINT blob_locations_segment_fk FOREIGN KEY (segment_id) REFERENCES segments (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
