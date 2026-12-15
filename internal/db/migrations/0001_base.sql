-- Domains, accounts, addresses, mailboxes and messages.
--
-- Migrations are append-only: a file that exists is never edited, renamed or deleted. A
-- change is a new file with the next number.
--
-- MODSEQ: accounts.modseq goes up by one with every change in the account, and every row
-- that changed gets that number. It is the state of JMAP and the MODSEQ of IMAP
-- (CONDSTORE, QRESYNC). A change first updates the account's row, which locks it, so the
-- changes of one account commit in the order of their numbers.

CREATE TABLE IF NOT EXISTS domains (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  -- Lower case; an internationalised name in its ASCII form (xn--...).
  name VARCHAR(253) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  created_at DATETIME(3) NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY domains_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS accounts (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  -- The name of the person or the team, for people to read.
  name VARCHAR(255) NOT NULL DEFAULT '',
  -- Argon2id in PHC format; NULL is an account nobody can log in to with a password.
  password_hash VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NULL,
  -- NULL is no limit.
  quota_bytes BIGINT UNSIGNED NULL,
  -- The sizes of the account's messages together; a message in two mailboxes counts once.
  used_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
  modseq BIGINT UNSIGNED NOT NULL DEFAULT 0,
  -- The last UIDVALIDITY given to a mailbox of this account, so none is given twice.
  last_uidvalidity INT UNSIGNED NOT NULL DEFAULT 0,
  created_at DATETIME(3) NOT NULL,
  PRIMARY KEY (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Where mail for an address goes. Every address of an account can log in to it.
CREATE TABLE IF NOT EXISTS addresses (
  domain_id BIGINT UNSIGNED NOT NULL,
  -- Lower case, Unicode NFC.
  local_part VARCHAR(64) NOT NULL,
  account_id BIGINT UNSIGNED NOT NULL,
  -- 1 for the address the account was made with, 0 for an alias.
  is_primary TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME(3) NOT NULL,
  PRIMARY KEY (domain_id, local_part),
  KEY addresses_account (account_id),
  CONSTRAINT addresses_domain_fk FOREIGN KEY (domain_id) REFERENCES domains (id),
  CONSTRAINT addresses_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

CREATE TABLE IF NOT EXISTS mailboxes (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  account_id BIGINT UNSIGNED NOT NULL,
  -- 0 is the top level (not NULL, which a unique key does not compare).
  parent_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
  name VARCHAR(255) NOT NULL,
  -- A role of JMAP and IMAP SPECIAL-USE: inbox, drafts, sent, junk, trash, archive.
  role VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NULL,
  uidvalidity INT UNSIGNED NOT NULL,
  uidnext INT UNSIGNED NOT NULL DEFAULT 1,
  created_modseq BIGINT UNSIGNED NOT NULL,
  modseq BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY mailboxes_name (account_id, parent_id, name),
  UNIQUE KEY mailboxes_role (account_id, role),
  KEY mailboxes_modseq (account_id, modseq),
  CONSTRAINT mailboxes_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The messages themselves are files named by their hash, shared by every message with the
-- same bytes. A file is written only after its row here exists, and removed only together
-- with it.
CREATE TABLE IF NOT EXISTS blobs (
  -- SHA-256 of the bytes.
  hash BINARY(32) NOT NULL,
  size BIGINT UNSIGNED NOT NULL,
  -- When to see whether a message still uses it, and remove it if not: set when it is
  -- stored and when a message that used it goes. NULL: in use, nothing to look at.
  check_after DATETIME(3) NULL,
  PRIMARY KEY (hash),
  KEY blobs_check_after (check_after)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- A message of an account, in one or more of its mailboxes. No ON DELETE CASCADE on the
-- account: removing messages also has to set check_after of their blobs.
CREATE TABLE IF NOT EXISTS messages (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  account_id BIGINT UNSIGNED NOT NULL,
  blob_hash BINARY(32) NOT NULL,
  size BIGINT UNSIGNED NOT NULL,
  -- INTERNALDATE in IMAP, receivedAt in JMAP.
  received_at DATETIME(3) NOT NULL,
  -- Bits: 1 seen, 2 answered, 4 flagged, 8 draft.
  flags SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  -- Every other keyword, lower case, sorted, separated by one space.
  keywords VARCHAR(1024) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '',
  created_modseq BIGINT UNSIGNED NOT NULL,
  modseq BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (id),
  KEY messages_modseq (account_id, modseq),
  KEY messages_received (account_id, received_at),
  KEY messages_blob (blob_hash),
  CONSTRAINT messages_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id),
  CONSTRAINT messages_blob_fk FOREIGN KEY (blob_hash) REFERENCES blobs (hash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- The messages in a mailbox, with their UIDs. modseq also goes up when the message itself
-- changes, so what changed in a mailbox is one range of mailbox_messages_modseq.
CREATE TABLE IF NOT EXISTS mailbox_messages (
  mailbox_id BIGINT UNSIGNED NOT NULL,
  uid INT UNSIGNED NOT NULL,
  message_id BIGINT UNSIGNED NOT NULL,
  modseq BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (mailbox_id, uid),
  UNIQUE KEY mailbox_messages_message (message_id, mailbox_id),
  KEY mailbox_messages_modseq (mailbox_id, modseq),
  CONSTRAINT mailbox_messages_mailbox_fk FOREIGN KEY (mailbox_id) REFERENCES mailboxes (id),
  CONSTRAINT mailbox_messages_message_fk FOREIGN KEY (message_id) REFERENCES messages (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- UIDs that left a mailbox, for a client that comes back (VANISHED in IMAP QRESYNC).
CREATE TABLE IF NOT EXISTS expunged_uids (
  mailbox_id BIGINT UNSIGNED NOT NULL,
  uid INT UNSIGNED NOT NULL,
  modseq BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (mailbox_id, uid),
  KEY expunged_uids_modseq (mailbox_id, modseq),
  CONSTRAINT expunged_uids_mailbox_fk FOREIGN KEY (mailbox_id) REFERENCES mailboxes (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- What was destroyed, for the changes methods of JMAP.
CREATE TABLE IF NOT EXISTS destroyed (
  account_id BIGINT UNSIGNED NOT NULL,
  -- message or mailbox.
  kind VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  object_id BIGINT UNSIGNED NOT NULL,
  modseq BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (account_id, kind, object_id),
  KEY destroyed_modseq (account_id, modseq),
  CONSTRAINT destroyed_account_fk FOREIGN KEY (account_id) REFERENCES accounts (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
