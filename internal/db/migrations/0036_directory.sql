-- Domains, accounts and addresses that come from another database (MISIV_DIRECTORY_URL), such as
-- that of a control panel. The server takes them over and keeps them up to date; what comes from
-- there is not changed here.

ALTER TABLE domains
  ADD COLUMN from_directory TINYINT(1) NOT NULL DEFAULT 0;

ALTER TABLE accounts
  ADD COLUMN from_directory TINYINT(1) NOT NULL DEFAULT 0,
  -- SHA-256 of the password as the directory has it, to see when it changes there: password_hash
  -- can have a newer hash of the same password.
  ADD COLUMN directory_password BINARY(32) NULL,
  -- When the directory no longer had it; NULL while it does. Nobody can log in to it then and it
  -- gets no mail, and some time later it is removed.
  ADD COLUMN directory_gone_at DATETIME(3) NULL;

ALTER TABLE addresses
  ADD COLUMN from_directory TINYINT(1) NOT NULL DEFAULT 0;
