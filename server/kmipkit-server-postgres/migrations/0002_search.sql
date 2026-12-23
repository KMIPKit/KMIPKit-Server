-- Schema change 2: what a search of a big catalogue needs
-- (docs/decisions/0021-locate-a-search-in-the-catalogue.md).

-- What a search asks of the object itself, beside the state the last
-- operation left: the dates that move the state by themselves, and the
-- mask of what the object may be used for. A search by the state of now,
-- or by the bits of the mask, reads one row for each object and no
-- attribute. Each is the least number of its attributes of that name,
-- which is the one of the specification, and the server writes them
-- whenever it writes the object.
ALTER TABLE objects
    ADD COLUMN activation_date bigint,
    ADD COLUMN deactivation_date bigint,
    ADD COLUMN protect_stop_date bigint,
    ADD COLUMN usage_mask bigint;

UPDATE objects o SET
    activation_date = (SELECT min(a.number_key) FROM attributes a
        WHERE a.tenant = o.tenant AND a.object_id = o.id AND a.name = 'Activation Date'),
    deactivation_date = (SELECT min(a.number_key) FROM attributes a
        WHERE a.tenant = o.tenant AND a.object_id = o.id AND a.name = 'Deactivation Date'),
    protect_stop_date = (SELECT min(a.number_key) FROM attributes a
        WHERE a.tenant = o.tenant AND a.object_id = o.id AND a.name = 'Protect Stop Date'),
    usage_mask = (SELECT min(a.number_key) FROM attributes a
        WHERE a.tenant = o.tenant AND a.object_id = o.id AND a.name = 'Cryptographic Usage Mask');

-- A search is of the objects of an owner, the most recently created
-- first, and stops at its limit: it walks this index backwards.
CREATE INDEX objects_by_owner ON objects (tenant, owner, seq);

-- What a search compares of an attribute depends on which attribute it
-- is: 256 is the length of most keys and the date of none. With these
-- PostgreSQL counts the two together, and knows a value most objects have
-- from one that few do, which decides where it starts a search.
CREATE STATISTICS attributes_numbers (mcv) ON name, number_key FROM attributes;
CREATE STATISTICS attributes_texts (mcv) ON name, text_key FROM attributes;
