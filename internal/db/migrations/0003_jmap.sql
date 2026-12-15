-- What JMAP needs to show a list without opening messages: what a message says about
-- itself, threads, and counts of each mailbox.

-- What message.Parse found. It belongs to the bytes, so all accounts that got the same
-- message share it.
ALTER TABLE blobs
  -- message.ContentVersion when it was read; 0 is never. An older one is read again.
  ADD COLUMN content_version SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  -- JSON.
  ADD COLUMN content MEDIUMBLOB NULL,
  -- The same once more, to search and to sort by.
  ADD COLUMN sent_at DATETIME NULL,
  ADD COLUMN has_attachment TINYINT(1) NOT NULL DEFAULT 0,
  ADD COLUMN subject VARCHAR(1000) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  ADD COLUMN from_text VARCHAR(1000) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NOT NULL DEFAULT '',
  ADD COLUMN to_text TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NULL,
  ADD COLUMN cc_text TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NULL,
  ADD COLUMN bcc_text TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci NULL;

-- The messages of one conversation have the same thread_id, which never changes. It is the
-- created_modseq of the first one, so it is only unique within the account.
ALTER TABLE messages
  ADD COLUMN thread_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
  ADD KEY messages_thread (account_id, thread_id, received_at);

UPDATE messages SET thread_id = created_modseq WHERE thread_id = 0;

-- Which thread a new message belongs to: the one that has one of its message IDs.
CREATE TABLE IF NOT EXISTS thread_refs (
  account_id BIGINT UNSIGNED NOT NULL,
  -- The start of the SHA-256 of a subject and a message ID.
  ref BINARY(16) NOT NULL,
  thread_id BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (account_id, ref, thread_id),
  KEY thread_refs_thread (account_id, thread_id),
  CONSTRAINT thread_refs_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Copies of columns of messages, so a mailbox is listed, sorted and counted from one index.
ALTER TABLE mailbox_messages
  ADD COLUMN thread_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
  ADD COLUMN received_at DATETIME(3) NOT NULL DEFAULT '2000-01-01 00:00:00',
  ADD COLUMN flags SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  ADD COLUMN keywords VARCHAR(1024) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
  ADD KEY mailbox_messages_received (mailbox_id, received_at, message_id, thread_id, flags);

UPDATE mailbox_messages mm JOIN messages m ON m.id = mm.message_id
  SET mm.thread_id = m.thread_id, mm.received_at = m.received_at, mm.flags = m.flags, mm.keywords = m.keywords
  WHERE mm.thread_id = 0;

ALTER TABLE mailboxes
  ADD COLUMN total INT NOT NULL DEFAULT 0,
  -- Neither seen nor a draft.
  ADD COLUMN unseen INT NOT NULL DEFAULT 0,
  -- The MODSEQ of the last change of these two. modseq is for the mailbox itself.
  ADD COLUMN counts_modseq BIGINT UNSIGNED NOT NULL DEFAULT 0,
  ADD COLUMN sort_order INT UNSIGNED NOT NULL DEFAULT 0,
  ADD COLUMN is_subscribed TINYINT(1) NOT NULL DEFAULT 1;

UPDATE mailboxes b SET
  total = (SELECT COUNT(*) FROM mailbox_messages mm WHERE mm.mailbox_id = b.id),
  unseen = (SELECT COUNT(*) FROM mailbox_messages mm WHERE mm.mailbox_id = b.id AND mm.flags & 9 = 0);

-- The thread a message was in, because that changed too.
ALTER TABLE destroyed
  ADD COLUMN thread_id BIGINT UNSIGNED NOT NULL DEFAULT 0;

-- What an account uploaded, and may use in a message until RemoveUnusedBlobs takes it.
CREATE TABLE IF NOT EXISTS uploads (
  account_id BIGINT UNSIGNED NOT NULL,
  hash BINARY(32) NOT NULL,
  created_at DATETIME(3) NOT NULL,
  PRIMARY KEY (account_id, hash),
  KEY uploads_hash (hash),
  CONSTRAINT uploads_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE,
  CONSTRAINT uploads_blob_fk FOREIGN KEY (hash) REFERENCES blobs (hash) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
