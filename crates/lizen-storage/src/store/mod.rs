//! `SeaORM` backed repository implementations (`SQLite` / `PostgreSQL` / `MySQL`).

mod admin;
mod application;
mod cloudfn;
mod convert;
mod licensing;
mod maintenance;
mod overview;
mod risk;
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
        let db_url = normalize_sqlite_url(db_url);
        let is_sqlite = db_url.starts_with("sqlite:");
        let is_memory = is_sqlite && db_url.contains(":memory:");

        let mut options = ConnectOptions::new(db_url);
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

fn starts_with_windows_drive(value: &str) -> bool {
    let mut chars = value.chars();
    matches!(chars.next(), Some(drive) if drive.is_ascii_alphabetic())
        && matches!(chars.next(), Some(':'))
}

/// Normalizes Windows drive-letter `SQLite` URLs to the single format accepted
/// by both `sea-orm`'s `url::Url::parse` and `sqlx-sqlite`: `sqlite:C:/...`.
///
/// Query parameters are never modified. Non-Windows, relative, in-memory, and
/// non-SQLite URLs are returned verbatim.
pub(crate) fn normalize_sqlite_url(db_url: &str) -> String {
    if !db_url.starts_with("sqlite:") {
        return db_url.to_owned();
    }
    let (path, query) = match db_url.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (db_url, None),
    };
    let rest = path.strip_prefix("sqlite:").unwrap_or(path);
    let windows_path = if let Some(candidate) = rest.strip_prefix("///") {
        starts_with_windows_drive(candidate).then_some(candidate)
    } else if let Some(candidate) = rest.strip_prefix("//") {
        starts_with_windows_drive(candidate).then_some(candidate)
    } else if starts_with_windows_drive(rest) {
        Some(rest)
    } else {
        None
    };
    let normalized_path = match windows_path {
        Some(candidate) => format!("sqlite:{}", candidate.replace('\\', "/")),
        None => path.to_owned(),
    };
    match query {
        Some(query) => format!("{normalized_path}?{query}"),
        None => normalized_path,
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

#[cfg(test)]
mod tests {
    use super::normalize_sqlite_url;
    use sea_orm::sqlx::sqlite::SqliteConnectOptions;
    use std::str::FromStr as _;

    #[test]
    fn normalizes_windows_drive_sqlite_urls_without_touching_query() {
        assert_eq!(
            normalize_sqlite_url("sqlite://C:\\data\\lizen.db?mode=rwc"),
            "sqlite:C:/data/lizen.db?mode=rwc"
        );
        assert_eq!(
            normalize_sqlite_url("sqlite://C:/data/lizen.db?mode=rwc"),
            "sqlite:C:/data/lizen.db?mode=rwc"
        );
        assert_eq!(
            normalize_sqlite_url("sqlite:///C:\\data\\lizen.db?mode=rwc"),
            "sqlite:C:/data/lizen.db?mode=rwc"
        );
        assert_eq!(
            normalize_sqlite_url("sqlite:///C:/data/lizen.db?mode=rwc&cache=shared"),
            "sqlite:C:/data/lizen.db?mode=rwc&cache=shared"
        );
        assert_eq!(
            normalize_sqlite_url("sqlite:C:\\Users\\foo\\lizen.db?mode=rwc"),
            "sqlite:C:/Users/foo/lizen.db?mode=rwc"
        );
        assert_eq!(
            normalize_sqlite_url("sqlite:C:/Users/foo/lizen.db?mode=rwc"),
            "sqlite:C:/Users/foo/lizen.db?mode=rwc"
        );
    }

    #[test]
    fn leaves_non_windows_and_non_sqlite_urls_unchanged() {
        for unchanged in [
            "sqlite::memory:",
            "sqlite://./lizen.db?mode=rwc",
            "sqlite:///data/lizen.db?mode=rwc",
            "postgres://user:pass@localhost:5432/lizen",
            "mysql://user:pass@localhost:3306/lizen",
            "postgresql://localhost/lizen",
            "not-a-url",
        ] {
            assert_eq!(normalize_sqlite_url(unchanged), unchanged);
        }
    }

    #[test]
    fn normalized_windows_url_parses_in_sqlx_and_sea_orm_connect_options() {
        let normalized = normalize_sqlite_url("sqlite://C:\\Users\\foo\\lizen.db?mode=rwc");
        assert_eq!(normalized, "sqlite:C:/Users/foo/lizen.db?mode=rwc");
        let parsed = SqliteConnectOptions::from_str(&normalized).expect("sqlx sqlite parse");
        assert_eq!(
            parsed.get_filename().to_string_lossy(),
            "C:/Users/foo/lizen.db"
        );
        let options = sea_orm::ConnectOptions::new(normalized.clone());
        assert_eq!(options.get_url(), normalized);
    }

    #[tokio::test]
    async fn normalized_windows_url_passes_sea_orm_url_parse_gate() {
        let normalized = normalize_sqlite_url("sqlite://C:/Users/foo/lizen.db?mode=rwc");
        let error = sea_orm::Database::connect(sea_orm::ConnectOptions::new(normalized.clone()))
            .await
            .expect_err("nonexistent Windows path must fail after URL parsing");
        let message = error.to_string();
        assert!(
            !message.contains("cannot be parsed"),
            "SeaORM rejected normalized URL as unparsable: {message}"
        );
    }
}
