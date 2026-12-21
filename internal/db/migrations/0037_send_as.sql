-- Domains that an account can send as, besides its own addresses: a login of a program that sends
-- for others, such as a relay for websites. * is every domain.
CREATE TABLE IF NOT EXISTS send_as (
  account_id BIGINT UNSIGNED NOT NULL,
  -- Lower case ASCII, or *.
  domain VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  PRIMARY KEY (account_id, domain),
  CONSTRAINT send_as_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

ALTER TABLE accounts
  -- How many recipients it can send to in an hour; NULL is MISIV_RECIPIENTS_PER_HOUR, 0 no limit.
  ADD COLUMN recipients_per_hour INT UNSIGNED NULL;
