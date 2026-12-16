-- Every message looks up its recipients. With this in the row of the address, only mail for one
-- that forwards has to look further.
ALTER TABLE addresses
  -- 1: there are rows in forwards.
  ADD COLUMN has_forwards TINYINT(1) NOT NULL DEFAULT 0;

UPDATE addresses SET has_forwards = 1
  WHERE EXISTS (SELECT 1 FROM forwards f WHERE f.domain_id = addresses.domain_id AND f.local_part = addresses.local_part);
