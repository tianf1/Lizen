//! Persistence layer (`SeaORM` for `SQLite` / `PostgreSQL` / `MySQL`) and
//! ephemeral `StateStore` (`InMemoryStateStore`).

pub mod entities;
pub mod migrations;
pub mod state;
pub mod store;

pub use migrations::Migrator;
pub use state::InMemoryStateStore;
pub use store::{ReencryptReport, SeaOrmStore, StorageContext, WorkspaceOverviewCounts};

/// Protocol version inherited from the domain boundary.
pub const STORAGE_PROTOCOL_VERSION: u8 = lizen_domain::SUPPORTED_PROTOCOL_VERSION;

#[cfg(test)]
mod tests {
    use super::STORAGE_PROTOCOL_VERSION;

    #[test]
    fn links_against_domain() {
        assert_eq!(STORAGE_PROTOCOL_VERSION, 1);
    }
}
