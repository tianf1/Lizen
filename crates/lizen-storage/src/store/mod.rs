//! `SeaORM` backed repository implementations (`SQLite` / `PostgreSQL` / `MySQL`).

mod admin;
mod application;
mod convert;
mod licensing;
mod maintenance;
mod overview;
mod security;
mod session;
mod workspace;

use std::sync::Arc;
use std::time::Duration;

use lizen_domain::{DomainError, DomainResult};
use lizen_proto::MasterKeyRing;
use sea_orm::sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqliteSynchronous};
use sea_orm::{
    ConnectOptions, ConnectionTrait, Database, DatabaseBackend, DatabaseConnection, Statement,
};
use sea_orm_migration::MigratorTrait;
use tracing::debug;

use crate::migrations::Migrator;

pub use maintenance::ReencryptReport;
pub use overview::WorkspaceOverviewCounts;

/// Shared persistence context: the `SeaORM` connection plus the master key ring
/// used for field-level envelope encryption.
#[derive(Debug, Clone)]
pub struct StorageContext {
    /// `SeaORM` database connection (pooled).
    pub db: DatabaseConnection,
    /// Active + historical master keys for vault seal/open.
    pub key_ring: Arc<MasterKeyRing>,
}

/// `SeaORM` store implementing every repository port.
///
/// Cloning is cheap (the connection pool and key ring are reference-counted),
/// so a single store can be shared across concurrent tasks.
#[derive(Debug, Clone)]
pub struct SeaOrmStore {
    ctx: StorageContext,
}

impl SeaOrmStore {
    /// Wraps an existing database connection and key ring.
    #[must_use]
    pub fn new(db: DatabaseConnection, key_ring: Arc<MasterKeyRing>) -> Self {
        Self {
            ctx: StorageContext { db, key_ring },
        }
    }

    /// Returns the shared storage context.
    #[must_use]
    pub fn context(&self) -> &StorageContext {
        &self.ctx
    }

    /// Returns the underlying `SeaORM` database connection.
    #[must_use]
    pub fn database(&self) -> &DatabaseConnection {
        &self.ctx.db
    }

    /// Returns the master key ring.
    #[must_use]
    pub fn key_ring(&self) -> &Arc<MasterKeyRing> {
        &self.ctx.key_ring
    }

    /// Connects to the database identified by `db_url` (applying `SQLite`
    /// production pragmas when the URL starts with `sqlite:`), then runs all
    /// pending migrations.
    ///
    /// Safe to call repeatedly on the same database: already-applied migrations
    /// are skipped by `sea-orm-migration`'s `seaql_migrations` ledger.
    pub async fn connect_and_migrate(
        db_url: &str,
        key_ring: Arc<MasterKeyRing>,
    ) -> DomainResult<Self> {
        let store = Self::connect(db_url, key_ring).await?;
        store.run_migrations().await?;
        Ok(store)
    }

    /// Connects and applies `SQLite` pragmas without running migrations.
    pub async fn connect(db_url: &str, key_ring: Arc<MasterKeyRing>) -> DomainResult<Self> {
        let is_sqlite = db_url.starts_with("sqlite:");
        let is_memory = is_sqlite && db_url.contains(":memory:");

        let mut options = ConnectOptions::new(db_url.to_owned());
        options
            .max_connections(if is_memory { 1 } else { 16 })
            .min_connections(1)
            .connect_timeout(Duration::from_secs(15))
            .sqlx_logging(false);

        if is_sqlite {
            options.map_sqlx_sqlite_opts(move |opts: SqliteConnectOptions| {
                let opts = opts
                    .foreign_keys(true)
                    .synchronous(SqliteSynchronous::Normal)
                    .busy_timeout(Duration::from_millis(5_000));
                if is_memory {
                    // `:memory:` databases cannot use WAL; SQLite returns
                    // "memory" for the pragma instead of erroring.
                    opts
                } else {
                    opts.journal_mode(SqliteJournalMode::Wal)
                }
            });
        }

        let db = Database::connect(options).await.map_err(storage_err)?;
        if is_sqlite {
            apply_sqlite_pragmas(&db, is_memory).await?;
        }

        Ok(Self {
            ctx: StorageContext { db, key_ring },
        })
    }

    /// Runs all pending migrations against this store's connection.
    pub async fn run_migrations(&self) -> DomainResult<()> {
        Migrator::up(&self.ctx.db, None)
            .await
            .map_err(storage_err)?;
        debug!(backend = ?self.ctx.db.get_database_backend(), "lizen-storage migrations applied");
        Ok(())
    }

    /// Closes the underlying connection pool.
    pub async fn close(&self) -> DomainResult<()> {
        self.ctx.db.clone().close().await.map_err(storage_err)
    }
}

async fn apply_sqlite_pragmas(db: &DatabaseConnection, is_memory: bool) -> DomainResult<()> {
    // Connection-wide settings are already applied per connection through
    // `SqliteConnectOptions`; these statements also cover the current pooled
    // connection and verify the configured values.
    db.execute_unprepared("PRAGMA journal_mode = WAL")
        .await
        .map_err(storage_err)?;
    db.execute_unprepared("PRAGMA synchronous = NORMAL")
        .await
        .map_err(storage_err)?;
    db.execute_unprepared("PRAGMA foreign_keys = ON")
        .await
        .map_err(storage_err)?;
    db.execute_unprepared("PRAGMA busy_timeout = 5000")
        .await
        .map_err(storage_err)?;

    if !is_memory {
        let row = db
            .query_one(Statement::from_string(
                DatabaseBackend::Sqlite,
                "PRAGMA journal_mode".to_owned(),
            ))
            .await
            .map_err(storage_err)?
            .ok_or_else(|| {
                DomainError::Storage("PRAGMA journal_mode returned no row".to_owned())
            })?;
        let raw_mode: String = row.try_get_by_index(0).map_err(storage_err)?;
        let mode = raw_mode.to_ascii_lowercase();
        if mode != "wal" {
            return Err(DomainError::Storage(format!(
                "SQLite WAL mode could not be enabled (got {mode})"
            )));
        }
    }
    Ok(())
}

/// Maps any displayable backend/driver error into [`DomainError::Storage`].
pub(crate) fn storage_err(error: impl std::fmt::Display) -> DomainError {
    DomainError::Storage(error.to_string())
}

/// Maps uniqueness violations from any of the three supported databases into
/// [`DomainError::AlreadyExists`].
pub(crate) fn map_unique_violation(
    error: &sea_orm::DbErr,
    entity: &'static str,
    field: &'static str,
) -> DomainError {
    let message = error.to_string().to_ascii_lowercase();
    if message.contains("unique") || message.contains("duplicate") {
        DomainError::AlreadyExists { entity, field }
    } else {
        DomainError::Storage(error.to_string())
    }
}

/// Decodes an enum column using its stable `from_db_str` parser.
pub(crate) fn decode_enum<T>(
    raw: &str,
    parser: fn(&str) -> Option<T>,
    column: &'static str,
) -> DomainResult<T> {
    parser(raw).ok_or_else(|| DomainError::Storage(format!("invalid value in {column}: {raw}")))
}
