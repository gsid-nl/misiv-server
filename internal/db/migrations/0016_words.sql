-- An index of the words in messages (internal/words), so that a search in the text of a mailbox of
-- 100,000 messages does not read all of them. The worker makes it after the messages came in. The
-- newest messages are not in it yet: a search reads those.

-- An index of a part of the messages of an account: those with an ID after after_message, up to
-- last_message. The worker makes one of every 200 new messages or more, and merges them, so that
-- an account has only a few.
CREATE TABLE IF NOT EXISTS word_segments (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  account_id BIGINT UNSIGNED NOT NULL,
  -- words.Version when it was made. Another version is of no use.
  version SMALLINT UNSIGNED NOT NULL,
  -- 1 while a server is making it, so that only one does that for an account, and then NULL. When
  -- touched_at is long ago that server stopped halfway.
  making TINYINT UNSIGNED NULL,
  touched_at DATETIME(3) NOT NULL,
  after_message BIGINT UNSIGNED NOT NULL,
  last_message BIGINT UNSIGNED NOT NULL,
  messages INT UNSIGNED NOT NULL,
  -- The IDs of its messages: varints, each the difference with the one before. They can be of
  -- messages that are gone.
  message_ids LONGBLOB NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY word_segments_making (account_id, version, making),
  CONSTRAINT word_segments_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The pages of a segment (words.Page). A search reads words of all of them, and lists only of the
-- pages with a word that it looks for.
CREATE TABLE IF NOT EXISTS word_pages (
  segment_id BIGINT UNSIGNED NOT NULL,
  page INT UNSIGNED NOT NULL,
  kind TINYINT UNSIGNED NOT NULL,
  words MEDIUMBLOB NOT NULL,
  lists MEDIUMBLOB NOT NULL,
  PRIMARY KEY (segment_id, page),
  CONSTRAINT word_pages_segment_fk FOREIGN KEY (segment_id) REFERENCES word_segments (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- To find the messages of an account after a certain one.
ALTER TABLE messages
  ADD KEY messages_account (account_id, id);
