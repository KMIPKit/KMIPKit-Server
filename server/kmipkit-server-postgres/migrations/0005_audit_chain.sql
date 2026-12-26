-- Schema change 5: the audit trail is a chain
-- (docs/decisions/0063-the-chain-of-the-audit-trail.md).

-- The hash of the line, over every field of it, written with it. The ones
-- that are here already get theirs from the program, in the transaction of
-- this change, because the key of the hash, if there is one, is not for the
-- database (`chain::begin`): that is when the column stops taking NULL.
-- Then the line has no place yet, and gets it a moment later, with the hash
-- of the chain. That is the one change a line has in its life.
ALTER TABLE audit
    ADD COLUMN line_hash bytea CHECK (octet_length(line_hash) = 32),
    ADD COLUMN place bigint CHECK (place > 0),
    ADD COLUMN hash bytea CHECK (octet_length(hash) = 32),
    ADD CONSTRAINT audit_chained CHECK ((place IS NULL) = (hash IS NULL));
CREATE UNIQUE INDEX audit_place ON audit (place) WHERE place IS NOT NULL;
CREATE INDEX audit_waiting ON audit (seq) WHERE place IS NULL;

-- One row: where the chain ends, and up to where it was sent out. Who gives
-- places to lines has its lock, so there is one chain.
CREATE TABLE audit_chain (
    one boolean PRIMARY KEY DEFAULT true CHECK (one),
    place bigint NOT NULL DEFAULT 0,
    hash bytea NOT NULL DEFAULT decode(repeat('00', 32), 'hex') CHECK (octet_length(hash) = 32),
    sent bigint NOT NULL DEFAULT 0,
    -- Which key the chain was begun with, or that it was with none. It
    -- tells nothing of the key.
    key_check bytea CHECK (octet_length(key_check) = 32)
);
INSERT INTO audit_chain DEFAULT VALUES;
