//! v0.1 database migrations (cross-database `SQLite` / `PostgreSQL` / `MySQL`).

mod m20261223_000001_create_v01_schema;
mod m20261230_000002_create_v02_cloudfn_schema;
mod m20261231_000003_create_v02_risk_schema;

use sea_orm_migration::prelude::*;

/// Standard `lizen-storage` migrator.
#[derive(Debug)]
pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20261223_000001_create_v01_schema::Migration),
            Box::new(m20261230_000002_create_v02_cloudfn_schema::Migration),
            Box::new(m20261231_000003_create_v02_risk_schema::Migration),
        ]
    }
}
