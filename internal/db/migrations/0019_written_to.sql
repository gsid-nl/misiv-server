-- Whom an account wrote to, for its spam filter: mail from them is not for Junk. This has those of
-- the messages that outgoing does not have any more. There is no foreign key to accounts, as with the
-- other tables of the filter: what removes an account has to empty it too.
CREATE TABLE IF NOT EXISTS written_to (
  account_id BIGINT UNSIGNED NOT NULL,
  -- In lower case.
  address VARCHAR(320) NOT NULL,
  PRIMARY KEY (account_id, address)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
