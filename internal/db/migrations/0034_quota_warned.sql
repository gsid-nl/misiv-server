-- How full an account was when it was told last, in percent: 0, 80 or 95. It is told again when it
-- gets fuller; once it is emptier, the level goes down and it can be told again later.
ALTER TABLE accounts
  ADD COLUMN quota_warned TINYINT UNSIGNED NOT NULL DEFAULT 0;
