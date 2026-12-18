-- The maildirs of accounts that were removed, which the worker removes from the disk, see
-- internal/maildirsync. Only used when MISIV_MAIL_STORE is maildir.
CREATE TABLE IF NOT EXISTS maildir_removals (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  path VARCHAR(1024) NOT NULL,
  removed_at DATETIME(3) NOT NULL,
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
