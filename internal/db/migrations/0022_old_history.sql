-- What was destroyed is remembered, so that a client only has to read the changes. After a while the
-- worker takes the old rows out of destroyed and expunged_uids, or they would grow for ever.

-- A client with a state before history_from reads everything again: rows about what was destroyed
-- before it can be gone.
ALTER TABLE accounts
  ADD COLUMN history_from BIGINT UNSIGNED NOT NULL DEFAULT 0;

-- The MODSEQ that an account had once a week, because the rows do not have a date.
CREATE TABLE IF NOT EXISTS history_marks (
  account_id BIGINT UNSIGNED NOT NULL,
  modseq BIGINT UNSIGNED NOT NULL,
  marked_at DATETIME(3) NOT NULL,
  PRIMARY KEY (account_id, modseq),
  KEY history_marks_marked (marked_at),
  CONSTRAINT history_marks_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The UIDs that were expunged long ago, together in one row for each mailbox. modseq is the last
-- change among them, and uids the bytes of uidset.Set.Pack.
CREATE TABLE IF NOT EXISTS expunged_sets (
  mailbox_id BIGINT UNSIGNED NOT NULL,
  modseq BIGINT UNSIGNED NOT NULL,
  uids LONGBLOB NOT NULL,
  PRIMARY KEY (mailbox_id),
  CONSTRAINT expunged_sets_mailbox_fk FOREIGN KEY (mailbox_id) REFERENCES mailboxes (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
