-- What a message answers, so that a mail program can have a mailbox of 100,000 messages put in
-- threads (THREAD in IMAP) without reading all of them. It is 8 bytes of a hash for each message ID:
-- its own, zeros when it has none, and then those it answers, the closest one last. The worker reads
-- the messages from before this again.
ALTER TABLE messages
  ADD COLUMN reply_ids VARBINARY(408) NOT NULL DEFAULT '';
