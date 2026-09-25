-- 001_initial.down.sql
-- Reverse dependency order. Safe on a partially applied schema.
-- Dropping a table also drops its indexes.

DROP TABLE IF EXISTS edge_summaries;
DROP TABLE IF EXISTS batches;
DROP TABLE IF EXISTS agents;
