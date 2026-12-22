//! The battery of the core's `Store`, on PostgreSQL. Each check has an
//! empty catalogue of its own: a schema that is removed at the end.

use kmipkit_server_core::store::Store;
use kmipkit_server_core::store::battery::Opener;
use kmipkit_server_postgres::testing::TestCatalogue;

fn with_catalogue(check: fn(&Opener<'_>)) {
    let catalogue = TestCatalogue::new();
    check(&|plugin| {
        let store = catalogue.open(plugin)?;
        Ok(Box::new(store) as Box<dyn Store>)
    });
}

kmipkit_server_core::store_battery!(with_catalogue);
