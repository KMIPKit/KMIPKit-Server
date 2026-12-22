-- Schema change 2: what a search of a big catalogue needs
-- (docs/decisions/0021-locate-a-search-in-the-catalogue.md).

-- The dates that move the state of an object by themselves, beside the
-- state the last operation left: a search by the state of now reads one
-- row for each object, and no attribute. They are the earliest of its
-- attributes of these names, which are those of the specification, and
-- the server writes them whenever it writes the object.
ALTER TABLE objects
    ADD COLUMN activation_date bigint,
    ADD COLUMN deactivation_date bigint,
    ADD COLUMN protect_stop_date bigint;

UPDATE objects o SET
    activation_date = (SELECT min(a.number_key) FROM attributes a
        WHERE a.tenant = o.tenant AND a.object_id = o.id AND a.name = 'Activation Date'),
    deactivation_date = (SELECT min(a.number_key) FROM attributes a
        WHERE a.tenant = o.tenant AND a.object_id = o.id AND a.name = 'Deactivation Date'),
    protect_stop_date = (SELECT min(a.number_key) FROM attributes a
        WHERE a.tenant = o.tenant AND a.object_id = o.id AND a.name = 'Protect Stop Date');

-- A search is of the objects of an owner, the most recently created
-- first, and stops at its limit: it walks this index backwards.
CREATE INDEX objects_by_owner ON objects (tenant, owner, seq);
