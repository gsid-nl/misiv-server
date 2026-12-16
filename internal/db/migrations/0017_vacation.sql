-- The answer that whoever writes to somebody who is away gets: the VacationResponse of JMAP
-- (RFC 8621, section 8).

CREATE TABLE IF NOT EXISTS vacations (
  account_id BIGINT UNSIGNED NOT NULL,
  is_enabled TINYINT(1) NOT NULL,
  -- Messages from from_date on and before to_date get the answer. NULL is no limit.
  from_date DATETIME NULL,
  to_date DATETIME NULL,
  -- What is NULL the server makes itself.
  subject VARCHAR(1000) NULL,
  text_body MEDIUMTEXT NULL,
  html_body MEDIUMTEXT NULL,
  modseq BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (account_id),
  CONSTRAINT vacations_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Who had an answer, and when, so that nobody gets one for each message. It starts again when the
-- answer changes.
CREATE TABLE IF NOT EXISTS vacation_answers (
  account_id BIGINT UNSIGNED NOT NULL,
  sender VARCHAR(320) NOT NULL,
  answered_at DATETIME(3) NOT NULL,
  PRIMARY KEY (account_id, sender),
  KEY vacation_answers_at (answered_at),
  CONSTRAINT vacation_answers_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- New messages that can get an answer. The worker looks at them and removes them. There are no
-- foreign keys: it holds a row while it sends, and nobody may wait for that. A row of a message that
-- is gone does nothing.
CREATE TABLE IF NOT EXISTS vacation_messages (
  message_id BIGINT UNSIGNED NOT NULL,
  account_id BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (message_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

ALTER TABLE accounts
  -- 1: is_enabled in vacations. The lookup of a recipient reads this, so mail for somebody who is
  -- not away costs nothing more.
  ADD COLUMN is_away TINYINT(1) NOT NULL DEFAULT 0;
