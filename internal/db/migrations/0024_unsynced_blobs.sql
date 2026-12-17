-- The blobs of large messages that the database got before their bytes were safe on the disk:
-- the commit and the sync of the file go on at the same time, and the server answers when both
-- are done. The row goes when the sync is. A row of before the machine started again, or one
-- that is old, is checked: a message whose bytes were lost never got an answer, and goes too.
-- boot is the boot_id of Linux.

CREATE TABLE IF NOT EXISTS unsynced_blobs (
  hash BINARY(32) NOT NULL,
  boot CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  created_at DATETIME(3) NOT NULL,
  PRIMARY KEY (hash),
  KEY unsynced_blobs_created (created_at),
  CONSTRAINT unsynced_blobs_blob_fk FOREIGN KEY (hash) REFERENCES blobs (hash) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
