-- What an account cannot do for now, while it can do the rest: get mail in its mailbox, send it,
-- or read it. is_suspended stays as it is: nobody can log in to that one at all.
ALTER TABLE accounts
  ADD COLUMN no_receiving TINYINT(1) NOT NULL DEFAULT 0,
  ADD COLUMN no_sending TINYINT(1) NOT NULL DEFAULT 0,
  ADD COLUMN no_reading TINYINT(1) NOT NULL DEFAULT 0;
