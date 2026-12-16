-- What the server has to remember to get certificates with ACME, as from Let's Encrypt: the key
-- of its account there, the certificates with their keys, and for a moment the answer to a
-- question that shows that this server has the name. All servers on this database use them.
CREATE TABLE IF NOT EXISTS acme_files (
  name VARCHAR(255) NOT NULL,
  content MEDIUMBLOB NOT NULL,
  changed_at DATETIME(3) NOT NULL,
  PRIMARY KEY (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
