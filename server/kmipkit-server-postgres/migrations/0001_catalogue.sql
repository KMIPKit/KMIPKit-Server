-- Schema change 1: the catalogue. docs/catalogue.md says what each table
-- is for. A file that has been released is never edited: what changes
-- next is a new file with the next number.

-- One row: the plugin the catalogue was made with.
CREATE TABLE meta (
    single boolean CONSTRAINT meta_one_row PRIMARY KEY DEFAULT true CHECK (single),
    plugin text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- One row per object. `id` is unique in the whole catalogue, whatever the
-- tenant: it is also the label of the key in the backend.
CREATE TABLE objects (
    id text CONSTRAINT objects_id PRIMARY KEY,
    tenant text NOT NULL,
    -- The order of creation, for searches.
    seq bigint GENERATED ALWAYS AS IDENTITY,
    -- Grows with each change: a change names the version it read.
    version bigint NOT NULL DEFAULT 1,
    object_type bigint NOT NULL,
    state bigint NOT NULL,
    owner text NOT NULL,
    -- The reference of the plugin. Only the plugin understands it.
    key_ref bytea,
    key_class text CHECK (key_class IN ('symmetric', 'private', 'secret-data', 'opaque')),
    key_format bigint,
    public_part bytea,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT objects_tenant_id UNIQUE (tenant, id)
);
CREATE INDEX objects_by_creation ON objects (tenant, seq);

-- One row per value of an attribute. The tenant is here too, so that a row
-- cannot belong to an object of another tenant.
CREATE TABLE attributes (
    tenant text NOT NULL,
    object_id text NOT NULL,
    position bigint NOT NULL,
    name text NOT NULL,
    -- The whole value, as the core encodes it.
    value bytea NOT NULL,
    -- What a search compares: a text, or a number (dates are numbers, as
    -- KMIP counts them, so that any date of KMIP fits).
    text_key text,
    number_key bigint,
    CONSTRAINT attributes_position PRIMARY KEY (object_id, position),
    CONSTRAINT attributes_object FOREIGN KEY (tenant, object_id)
        REFERENCES objects (tenant, id) ON DELETE CASCADE,
    CONSTRAINT attributes_one_key CHECK (text_key IS NULL OR number_key IS NULL)
);
CREATE INDEX attributes_by_number ON attributes (tenant, name, number_key);
-- A hash, not a tree: a text of KMIP has no limit of length, and a tree
-- refuses a long one.
CREATE INDEX attributes_by_text ON attributes USING hash (text_key);

-- One row per operation that changes something in the backend. `open`
-- until it is finished or undone; it stays afterwards, for the report.
CREATE TABLE journal (
    seq bigint GENERATED ALWAYS AS IDENTITY CONSTRAINT journal_seq PRIMARY KEY,
    tenant text NOT NULL,
    object_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('create', 'import', 'destroy', 'state', 'attributes')),
    phase text NOT NULL DEFAULT 'open' CHECK (phase IN ('open', 'done', 'failed', 'undone')),
    attempts bigint NOT NULL DEFAULT 0,
    last_error text,
    opened_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    -- Until then the row belongs to the request that opened it, or the
    -- server waits to look again.
    due_at timestamptz NOT NULL,
    closed_at timestamptz
);
-- An object has one operation open at a time.
CREATE UNIQUE INDEX journal_one_open ON journal (object_id) WHERE phase = 'open';
CREATE INDEX journal_due ON journal (due_at) WHERE phase = 'open';

-- The audit trail: who, what, when, on which object, and how it went.
-- Rows are added, never changed. No column holds data or key material.
CREATE TABLE audit (
    seq bigint GENERATED ALWAYS AS IDENTITY CONSTRAINT audit_seq PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    tenant text NOT NULL,
    request bytea NOT NULL CHECK (octet_length(request) = 16),
    -- NULL: the server itself.
    client text,
    operation text NOT NULL,
    object_id text,
    -- NULL: the line written before the backend is called.
    outcome text
);
CREATE INDEX audit_by_object ON audit (tenant, object_id);
