use std::sync::Arc;

use marty_organization::{
    postgres::PostgresOrganizationStore, OrganizationApplication, OrganizationCache,
};
use mmf_data::MemoryCache;

pub fn local(store: PostgresOrganizationStore) -> Arc<OrganizationApplication> {
    let cache = OrganizationCache::new(
        Arc::new(MemoryCache::default()),
        Arc::new(MemoryCache::default()),
        Arc::new(MemoryCache::default()),
    );
    Arc::new(OrganizationApplication::new(store, cache).unwrap())
}
