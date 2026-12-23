-- Schema change 3: a name is of one object
-- (docs/decisions/0022-the-attributes-one-at-a-time.md).

-- One row per Name of an object that is not destroyed. The primary key
-- is what keeps a name of one object: two requests that give two objects
-- the same name at once cannot both be saved, whatever each of them read.
-- The key is the SHA-256 of the name in UTF-8, because a text of KMIP has
-- no limit of length and a tree refuses a long one. The rows go with
-- their object.
CREATE TABLE names (
    tenant text NOT NULL,
    name_hash bytea NOT NULL CHECK (octet_length(name_hash) = 32),
    object_id text NOT NULL,
    CONSTRAINT names_unique PRIMARY KEY (tenant, name_hash),
    CONSTRAINT names_object FOREIGN KEY (tenant, object_id)
        REFERENCES objects (tenant, id) ON DELETE CASCADE
);
CREATE INDEX names_by_object ON names (tenant, object_id);

-- The names a catalogue already has. Of two objects with one name, which
-- no server before this change refused, the older keeps it: the other
-- keeps its attribute, and the name is its own again when the older is
-- destroyed and the attribute is written again.
INSERT INTO names (tenant, name_hash, object_id)
SELECT a.tenant, sha256(convert_to(a.text_key, 'UTF8')), a.object_id
FROM attributes a JOIN objects o ON o.tenant = a.tenant AND o.id = a.object_id
WHERE a.name = 'Name' AND a.text_key IS NOT NULL AND o.state NOT IN (5, 6)
ORDER BY o.seq, a.position
ON CONFLICT DO NOTHING;
