-- A domain that is another one by another name: x@a.example is x@b.example, to receive mail, to
-- log in and to send as. What a.example has itself comes first.

ALTER TABLE domains
  -- The domain it is an alias of, or NULL. That one is no alias itself.
  ADD COLUMN alias_of_domain_id BIGINT UNSIGNED NULL;

ALTER TABLE domains
  ADD CONSTRAINT domains_alias_of_fk FOREIGN KEY (alias_of_domain_id) REFERENCES domains (id);
