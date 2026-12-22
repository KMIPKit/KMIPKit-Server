//! Every statement a request runs, as a constant.
//!
//! Two rules, and the tests below hold them:
//!
//! - No statement is built from text that comes from outside. Values travel
//!   as parameters (`$1`, `$2`...), apart from the statement. The one
//!   statement that is put together, the search, joins the constants of
//!   this file and the numbers of its own parameters.
//! - Every statement names the tenant, as its first parameter. The one
//!   that does not is for the server's own task, and its name ends in
//!   `ALL_TENANTS`.

pub(crate) const BEGIN: &str = "BEGIN ISOLATION LEVEL SERIALIZABLE";

pub(crate) const INSERT_OBJECT: &str = "\
    INSERT INTO objects \
        (tenant, id, object_type, state, owner, key_ref, key_class, key_format, public_part) \
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)";

pub(crate) const INSERT_ATTRIBUTE: &str = "\
    INSERT INTO attributes (tenant, object_id, position, name, value, text_key, number_key) \
    VALUES ($1, $2, $3, $4, $5, $6, $7)";

pub(crate) const SELECT_OBJECT: &str = "\
    SELECT version, object_type, state, owner, key_ref, key_class, key_format, public_part \
    FROM objects WHERE tenant = $1 AND id = $2";

pub(crate) const SELECT_ATTRIBUTES: &str = "\
    SELECT name, value, text_key, number_key \
    FROM attributes WHERE tenant = $1 AND object_id = $2 ORDER BY position";

pub(crate) const OBJECT_EXISTS: &str = "SELECT 1 FROM objects WHERE tenant = $1 AND id = $2";

pub(crate) const UPDATE_OBJECT: &str = "\
    UPDATE objects SET version = version + 1, object_type = $4, state = $5, owner = $6, \
        key_ref = $7, key_class = $8, key_format = $9, public_part = $10 \
    WHERE tenant = $1 AND id = $2 AND version = $3";

pub(crate) const DELETE_ATTRIBUTES: &str =
    "DELETE FROM attributes WHERE tenant = $1 AND object_id = $2";

pub(crate) const DELETE_OBJECT: &str =
    "DELETE FROM objects WHERE tenant = $1 AND id = $2 AND version = $3";

/// The search: this, then one `FIND_ATTRIBUTE` and one comparison for each
/// condition, then `FIND_ORDER`.
pub(crate) const FIND: &str = "SELECT o.id FROM objects o WHERE o.tenant = $1";
/// Followed by the number of the parameter with the name.
pub(crate) const FIND_ATTRIBUTE: &str = "\
    \x20AND EXISTS (SELECT 1 FROM attributes a \
    WHERE a.tenant = $1 AND a.object_id = o.id AND a.name = $";
/// Each followed by the number of its parameter.
pub(crate) const FIND_TEXT: &str = " AND a.text_key = $";
pub(crate) const FIND_NUMBER: &str = " AND a.number_key = $";
pub(crate) const FIND_FROM: &str = " AND a.number_key >= $";
pub(crate) const FIND_TO: &str = " AND a.number_key <= $";
/// The two together, with the mask in both parameters: `number & mask = mask`.
pub(crate) const FIND_BITS: &str = " AND a.number_key & $";
pub(crate) const FIND_BITS_ARE: &str = " = $";
pub(crate) const FIND_ORDER: &str = " ORDER BY o.seq DESC";

pub(crate) const JOURNAL_OPEN: &str = "\
    INSERT INTO journal (tenant, object_id, kind, due_at) \
    VALUES ($1, $2, $3, clock_timestamp() + $4::bigint * interval '1 millisecond') \
    RETURNING seq";

pub(crate) const JOURNAL_CLOSE: &str = "\
    UPDATE journal SET phase = $3, last_error = COALESCE($4, last_error), \
        closed_at = clock_timestamp() \
    WHERE tenant = $1 AND seq = $2 AND phase = 'open'";

pub(crate) const JOURNAL_RETRY: &str = "\
    UPDATE journal SET attempts = attempts + 1, last_error = $3, \
        due_at = clock_timestamp() + $4::bigint * interval '1 millisecond' \
    WHERE tenant = $1 AND seq = $2 AND phase = 'open'";

pub(crate) const JOURNAL_EXISTS: &str = "SELECT 1 FROM journal WHERE tenant = $1 AND seq = $2";

/// The columns of an open row. The two times are counted here, by the
/// clock of the database, in milliseconds.
macro_rules! journal_entry {
    ($rest:literal) => {
        concat!(
            "SELECT seq, tenant, object_id, kind, attempts, last_error, \
                (EXTRACT(EPOCH FROM clock_timestamp() - opened_at) * 1000)::bigint, \
                (EXTRACT(EPOCH FROM due_at - clock_timestamp()) * 1000)::bigint \
            FROM journal WHERE phase = 'open' AND ",
            $rest
        )
    };
}

pub(crate) const JOURNAL_OPEN_ON: &str = journal_entry!("tenant = $1 AND object_id = $2");

pub(crate) const JOURNAL_DUE_ALL_TENANTS: &str =
    journal_entry!("due_at <= clock_timestamp() ORDER BY due_at, seq LIMIT $1::bigint");

pub(crate) const INSERT_AUDIT: &str = "\
    INSERT INTO audit (tenant, request, client, operation, object_id, outcome) \
    VALUES ($1, $2, $3, $4, $5, $6)";

pub(crate) const SELECT_AUDIT: &str = "\
    SELECT at, request, client, operation, object_id, outcome \
    FROM audit WHERE tenant = $1 AND object_id = $2 ORDER BY seq";

#[cfg(test)]
mod tests {
    /// The statements of this file: the name of each constant and its text.
    fn statements() -> Vec<(&'static str, &'static str)> {
        let source = include_str!("sql.rs");
        let source = source
            .split("#[cfg(test)]")
            .next()
            .expect("the part before the tests");
        source
            .split("pub(crate) const ")
            .skip(1)
            .map(|constant| {
                let (name, text) = constant.split_once(": &str =").expect("a text constant");
                (name, text)
            })
            .collect()
    }

    #[test]
    fn every_statement_names_its_tenant() {
        let statements = statements();
        assert!(statements.len() > 20, "the statements were not found");
        let mut all_tenants = Vec::new();
        for (name, text) in statements {
            let names_it = text.contains("tenant = $1")
                || (text.contains("(tenant, ") && text.contains("VALUES ($1, "));
            // Parts of the search, which follow one that names it.
            let part = name.starts_with("FIND_") && name != "FIND_ATTRIBUTE";
            if name.ends_with("ALL_TENANTS") {
                all_tenants.push(name);
                assert!(!text.contains("tenant = "), "{name} is not for all tenants");
            } else if name != "BEGIN" && !part {
                assert!(
                    names_it,
                    "{name} does not name the tenant as its first parameter"
                );
            }
        }
        assert_eq!(all_tenants, ["JOURNAL_DUE_ALL_TENANTS"]);
    }

    /// The statements of requests are here, where the test above reads
    /// them, and are not written from values anywhere else.
    #[test]
    fn requests_have_no_statement_outside_this_file() {
        let store = include_str!("store.rs");
        for word in ["SELECT ", "INSERT ", "UPDATE ", "DELETE "] {
            assert!(
                !store.contains(word),
                "store.rs has {word:?}: a statement belongs in sql.rs, as a constant"
            );
        }
    }
}
