-- Schema change 4: the user of an audit line
-- (docs/decisions/0062-the-identity-of-the-clients.md).

-- The user of KMIP the request proved to be, or was refused as: one the
-- configuration has, or "(unknown)", and never a text a client made up.
-- NULL: the request gave none, or was before this change.
ALTER TABLE audit ADD COLUMN user_name text;
