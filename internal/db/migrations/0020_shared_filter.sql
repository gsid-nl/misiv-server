-- The filter that learns from everybody, for who did not teach their own much yet. Its rows in
-- spam_words and spam_learned have account 0. This is how many messages of an account it learned
-- from, so that nobody has too much of a say in it.
CREATE TABLE IF NOT EXISTS spam_shares (
  account_id BIGINT UNSIGNED NOT NULL,
  spam INT UNSIGNED NOT NULL DEFAULT 0,
  ham INT UNSIGNED NOT NULL DEFAULT 0,
  PRIMARY KEY (account_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
