-- Mail for addresses that a domain does not have.

ALTER TABLE domains
  -- The account that gets it, or NULL: then such mail is refused.
  ADD COLUMN catch_all_account_id BIGINT UNSIGNED NULL;

ALTER TABLE domains
  ADD CONSTRAINT domains_catch_all_fk FOREIGN KEY (catch_all_account_id) REFERENCES accounts (id) ON DELETE SET NULL;
