-- What IMAP needs besides JMAP.

-- The messages that have \Deleted, until somebody expunges them. JMAP may not show them
-- (RFC 8621, 4.1.1), so here a message has left its mailbox, and the account when it was in no
-- other one. It keeps its UID, and everything needed to bring it back.
CREATE TABLE IF NOT EXISTS deleted_messages (
  mailbox_id BIGINT UNSIGNED NOT NULL,
  uid INT UNSIGNED NOT NULL,
  account_id BIGINT UNSIGNED NOT NULL,
  -- The ID it has in messages, or had. No foreign key for that reason.
  message_id BIGINT UNSIGNED NOT NULL,
  modseq BIGINT UNSIGNED NOT NULL,
  blob_hash BINARY(32) NOT NULL,
  size BIGINT UNSIGNED NOT NULL,
  thread_id BIGINT UNSIGNED NOT NULL,
  received_at DATETIME(3) NOT NULL,
  flags SMALLINT UNSIGNED NOT NULL,
  keywords VARCHAR(1024) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  PRIMARY KEY (mailbox_id, uid),
  KEY deleted_messages_message (message_id),
  KEY deleted_messages_modseq (mailbox_id, modseq),
  KEY deleted_messages_blob (blob_hash),
  CONSTRAINT deleted_messages_mailbox_fk FOREIGN KEY (mailbox_id) REFERENCES mailboxes (id),
  CONSTRAINT deleted_messages_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id),
  CONSTRAINT deleted_messages_blob_fk FOREIGN KEY (blob_hash) REFERENCES blobs (hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The counts of STATUS in IMAP. total is without the messages with \Deleted, and unseen is
-- without drafts, as in JMAP.
ALTER TABLE mailboxes
  ADD COLUMN deleted INT NOT NULL DEFAULT 0,
  -- All without \Seen: drafts and deleted ones as well.
  ADD COLUMN not_seen INT NOT NULL DEFAULT 0,
  -- The sizes of all messages together, with the deleted ones.
  ADD COLUMN bytes BIGINT NOT NULL DEFAULT 0;

UPDATE mailboxes b SET
  not_seen = (SELECT COUNT(*) FROM mailbox_messages mm WHERE mm.mailbox_id = b.id AND mm.flags & 1 = 0),
  bytes = (SELECT COALESCE(SUM(m.size), 0) FROM mailbox_messages mm JOIN messages m ON m.id = mm.message_id WHERE mm.mailbox_id = b.id);
