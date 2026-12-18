-- Maildirs that follow the accounts, as Dovecot keeps them, see internal/maildirsync and
-- docs/mailstore.md. Only used when MISIV_MAIL_STORE is maildir.
CREATE TABLE IF NOT EXISTS maildirs (
  account_id BIGINT UNSIGNED NOT NULL,
  -- The directory of the maildir.
  path VARCHAR(1024) NOT NULL,
  -- The MODSEQ of the account that the maildir has; 0 is nothing yet.
  synced_modseq BIGINT UNSIGNED NOT NULL DEFAULT 0,
  PRIMARY KEY (account_id),
  CONSTRAINT maildirs_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The directory of each mailbox in its maildir. No foreign key to the mailbox: when that is
-- destroyed, the row says which directory goes.
CREATE TABLE IF NOT EXISTS maildir_folders (
  mailbox_id BIGINT UNSIGNED NOT NULL,
  account_id BIGINT UNSIGNED NOT NULL,
  -- In the maildir: '' for the inbox, '.Name.Child' for the others.
  dir VARCHAR(1024) NOT NULL,
  PRIMARY KEY (mailbox_id),
  KEY maildir_folders_account (account_id),
  CONSTRAINT maildir_folders_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
