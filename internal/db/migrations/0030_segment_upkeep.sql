-- Upkeep of segments (internal/segstore): compaction writes the records that live through it into
-- segments of the next generation, which seldom change again, and a check reads every sealed
-- segment now and then.
ALTER TABLE segments
  ADD COLUMN generation TINYINT UNSIGNED NOT NULL DEFAULT 0;

ALTER TABLE segments
  ADD COLUMN checked_at DATETIME(3) NULL;
