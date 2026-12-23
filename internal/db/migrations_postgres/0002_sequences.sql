-- The row of the numbers of outgoing, which 0025_sequences.sql of MariaDB adds and the schema of
-- 0001_base.sql does not have.

INSERT INTO sequences (name, next) SELECT 'outgoing', COALESCE(MAX(id), 0) + 1 FROM outgoing ON CONFLICT DO NOTHING;
