-- The spam filter of each account. It learns from what people move to Junk and out of it.

-- What was moved, until the worker learned from it, in the order of id.
CREATE TABLE IF NOT EXISTS spam_lessons (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  account_id BIGINT UNSIGNED NOT NULL,
  blob_hash BINARY(32) NOT NULL,
  -- 1: it is spam. 0: it is not.
  is_spam TINYINT(1) NOT NULL,
  -- 1: nobody said so. The worker took it from the mail that was read, because a filter also has
  -- to know what is no spam.
  is_example TINYINT(1) NOT NULL DEFAULT 0,
  -- 1: learned here, and another filter still has to hear of it.
  is_learned TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME(3) NOT NULL,
  PRIMARY KEY (id),
  KEY spam_lessons_next (is_learned, id),
  KEY spam_lessons_account (account_id, blob_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- What the filter of an account learned from. So a message counts once, and can still turn out
-- to be the other.
CREATE TABLE IF NOT EXISTS spam_learned (
  account_id BIGINT UNSIGNED NOT NULL,
  blob_hash BINARY(32) NOT NULL,
  is_spam TINYINT(1) NOT NULL,
  PRIMARY KEY (account_id, blob_hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- In how many messages a word was. The word is a number made from it (internal/bayes), and 0
-- is for all messages together.
CREATE TABLE IF NOT EXISTS spam_words (
  account_id BIGINT UNSIGNED NOT NULL,
  word BIGINT UNSIGNED NOT NULL,
  spam INT UNSIGNED NOT NULL DEFAULT 0,
  ham INT UNSIGNED NOT NULL DEFAULT 0,
  learned_on DATE NOT NULL,
  PRIMARY KEY (account_id, word)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- These three have no foreign key to accounts. It would lock the row of the account with every
-- word, and make new mail wait for that. What removes an account has to empty them too.

ALTER TABLE accounts
  -- 1: its filter learned enough to look at new mail. The lookup of a recipient reads this, so
  -- mail for an account without a filter costs nothing more.
  ADD COLUMN filters_spam TINYINT(1) NOT NULL DEFAULT 0;
