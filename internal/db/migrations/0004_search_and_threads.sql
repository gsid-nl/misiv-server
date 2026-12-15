-- Opening and searching a mailbox of 100,000 messages without reading all over the disk.

-- The texts to search in and to sort by go from blobs to messages. The blobs of one account
-- are all over their table, because the key is a hash, and its messages are next to each
-- other. The texts are without capitals and accents (store.Fold), so the database compares
-- bytes.
ALTER TABLE messages
  ADD COLUMN sent_at DATETIME NULL,
  ADD COLUMN has_attachment TINYINT(1) NOT NULL DEFAULT 0,
  ADD COLUMN subject_text VARCHAR(1000) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL DEFAULT '',
  -- Without "Re:" and such, to sort by.
  ADD COLUMN base_subject VARCHAR(200) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL DEFAULT '',
  ADD COLUMN from_text VARCHAR(1000) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL DEFAULT '',
  ADD COLUMN to_text TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
  ADD COLUMN cc_text TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL,
  ADD COLUMN bcc_text TEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL;

ALTER TABLE blobs
  DROP COLUMN sent_at,
  DROP COLUMN has_attachment,
  DROP COLUMN subject,
  DROP COLUMN from_text,
  DROP COLUMN to_text,
  DROP COLUMN cc_text,
  DROP COLUMN bcc_text;

-- The worker reads the messages from before this again, and fills the new columns.
UPDATE blobs SET content_version = 0;

-- Counting the threads of a mailbox takes longer than all else to show it.
ALTER TABLE mailboxes
  ADD COLUMN total_threads INT NOT NULL DEFAULT 0,
  -- Those with an unseen message, also when that one is in another mailbox.
  ADD COLUMN unseen_threads INT NOT NULL DEFAULT 0;

UPDATE mailboxes b SET
  total_threads = (SELECT COUNT(DISTINCT mm.thread_id) FROM mailbox_messages mm WHERE mm.mailbox_id = b.id),
  unseen_threads = (SELECT COUNT(DISTINCT mm.thread_id) FROM mailbox_messages mm WHERE mm.mailbox_id = b.id AND EXISTS (
    SELECT 1 FROM messages m WHERE m.account_id = b.account_id AND m.thread_id = mm.thread_id AND m.flags & 9 = 0));

-- Work that is done once, such as reading all messages again.
CREATE TABLE IF NOT EXISTS finished_work (
  name VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  version INT UNSIGNED NOT NULL,
  PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
