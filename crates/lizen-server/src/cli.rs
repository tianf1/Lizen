//! `lizen` single-binary CLI: `serve`, `init`, `migrate`, `keygen`, `doctor`.

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Args, Parser, Subcommand};
use lizen_domain::{
    AdminAuthService, AdminRepo, BootstrapAdminInput, DomainError, PasswordHasher, SecurityRepo,
    WorkspaceRepo,
};
use lizen_proto::{vault_open, vault_seal, MasterKey, MasterKeyRing, VaultContext};
use lizen_storage::{InMemoryStateStore, SeaOrmStore};
use sea_orm::{ConnectionTrait as _, Statement};
use sea_orm_migration::{MigrationStatus, MigratorTrait as _};
use serde::Serialize;
use thiserror::Error;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroize as _;

use crate::config::{
    build_key_ring, format_master_key, parse_cors_origins, parse_master_key, parse_trusted_proxies,
    validate_trust_proxy_config, ServerConfig, ServerMode, TrustedCidr,
};
use crate::state::{build_router, AppState};
use crate::static_ui::StaticUi;

/// Top-level `lizen` CLI.
#[derive(Debug, Parser)]
#[command(
    name = "lizen",
    version,
    about = "Lizen single-binary licensing and authentication server"
)]
pub struct Cli {
    /// Unified 12-factor configuration options.
    #[command(flatten)]
    pub global: GlobalArgs,
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Global configuration shared by all subcommands.
#[derive(Debug, Args)]
pub struct GlobalArgs {
    /// Database connection URL.
    #[arg(
        long,
        env = "LIZEN_DATABASE_URL",
        default_value = "sqlite://./lizen.db?mode=rwc",
        global = true
    )]
    pub database_url: String,
    /// Active master key.
    #[arg(long, env = "LIZEN_MASTER_KEY", global = true)]
    pub master_key: Option<String>,
    /// Comma-separated historical master keys for vault decryption during rotation.
    #[arg(
        long,
        env = "LIZEN_PREVIOUS_MASTER_KEYS",
        default_value = "",
        global = true
    )]
    pub previous_master_keys: String,
    /// TCP listen address for `serve`.
    #[arg(
        long,
        env = "LIZEN_BIND",
        default_value = "127.0.0.1:8080",
        global = true
    )]
    pub bind: String,
    /// Deployment mode.
    #[arg(
        long,
        env = "LIZEN_MODE",
        value_enum,
        default_value_t = ServerMode::SelfHosted,
        global = true
    )]
    pub mode: ServerMode,
    /// Trust X-Forwarded-For / X-Real-IP (default false).
    #[arg(
        long,
        env = "LIZEN_TRUST_PROXY",
        default_value_t = false,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        global = true
    )]
    pub trust_proxy: bool,
    /// Comma-separated CIDRs of trusted reverse proxies (only used with --trust-proxy).
    #[arg(
        long,
        env = "LIZEN_TRUSTED_PROXIES",
        default_value = "127.0.0.0/8,::1/128",
        global = true
    )]
    pub trusted_proxies: String,
    /// Add Secure to the admin session cookie (set false for local HTTP).
    #[arg(
        long,
        env = "LIZEN_COOKIE_SECURE",
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        global = true
    )]
    pub cookie_secure: bool,
    /// Comma-separated allowed CORS origins (never *).
    #[arg(long, env = "LIZEN_CORS_ORIGINS", default_value = "", global = true)]
    pub cors_origins: String,
    /// Optional runtime static UI directory override.
    #[arg(long, env = "LIZEN_UI_DIR", global = true)]
    pub ui_dir: Option<PathBuf>,
    /// Optional offline `MaxMind` `.mmdb` geographic database path.
    #[arg(long, env = "LIZEN_GEOIP_DB", global = true)]
    pub geoip_db: Option<PathBuf>,
    /// Optional explicit admin session HMAC secret.
    #[arg(long, env = "LIZEN_COOKIE_SECRET", global = true)]
    pub cookie_secret: Option<String>,
}

/// Supported subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the HTTP/WS server.
    Serve,
    /// Initialize the master key, database, workspace, and bootstrap admin.
    Init(InitArgs),
    /// Apply or inspect database migrations.
    Migrate(MigrateArgs),
    /// Generate a master key or re-encrypt the vault to a new active key.
    Keygen(KeygenArgs),
    /// Diagnose database, migrations, keys, clock, and UI resources.
    Doctor(DoctorArgs),
}

/// Arguments for `lizen init`.
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Initial administrator email.
    #[arg(long)]
    pub email: String,
    /// Initial administrator password.
    #[arg(long, env = "LIZEN_INIT_PASSWORD")]
    pub password: Option<String>,
    /// Optional workspace slug.
    #[arg(long)]
    pub workspace_slug: Option<String>,
    /// Optional workspace display name.
    #[arg(long)]
    pub workspace_name: Option<String>,
    /// Write the master key and database URL to this .env file.
    #[arg(long)]
    pub write_env: Option<PathBuf>,
}

/// Arguments for `lizen migrate`.
#[derive(Debug, Args)]
pub struct MigrateArgs {
    /// Only print migration status without applying pending migrations.
    #[arg(long)]
    pub status: bool,
}

/// Arguments for `lizen keygen`.
#[derive(Debug, Args)]
pub struct KeygenArgs {
    /// Key identifier for default generation mode.
    #[arg(long, default_value = "k1")]
    pub key_id: String,
    /// Re-encrypt all vault fields with the active and previous master keys.
    #[arg(long)]
    pub reencrypt: bool,
}

/// Arguments for `lizen doctor`.
#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Emit a machine-readable JSON report.
    #[arg(long)]
    pub json: bool,
}

/// CLI error type with password/key-safe messages.
#[derive(Debug, Error)]
pub enum CliError {
    /// Configuration or validation error.
    #[error("configuration error: {0}")]
    Config(String),
    /// Domain service/storage error.
    #[error("{0}")]
    Domain(#[from] DomainError),
    /// Filesystem or network IO error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization error.
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    /// Migration status query error.
    #[error("migration error: {0}")]
    Migration(String),
    /// One or more doctor checks failed.
    #[error("doctor checks failed")]
    DoctorFailed,
}

/// Parses CLI arguments and executes the selected subcommand.
pub async fn run() -> Result<(), CliError> {
    let cli = Cli::parse();
    run_cli(cli).await
}

/// Executes an already parsed CLI invocation (useful for tests).
pub async fn run_cli(cli: Cli) -> Result<(), CliError> {
    match &cli.command {
        Command::Serve => {
            init_tracing();
            serve(cli.global).await
        }
        Command::Init(args) => init(&cli.global, args).await,
        Command::Migrate(args) => migrate(&cli.global, args).await,
        Command::Keygen(args) => keygen(&cli.global, args).await,
        Command::Doctor(args) => doctor(&cli.global, args).await,
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("lizen_server=info,lizen=info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

fn server_config_with_proxies(
    global: &GlobalArgs,
    trusted_proxies: Vec<TrustedCidr>,
) -> Result<ServerConfig, CliError> {
    Ok(ServerConfig {
        database_url: global.database_url.clone(),
        bind: global.bind.clone(),
        mode: global.mode,
        trust_proxy: global.trust_proxy,
        trusted_proxies,
        cookie_secure: global.cookie_secure,
        cors_origins: parse_cors_origins(&global.cors_origins).map_err(CliError::Config)?,
        ui_dir: global.ui_dir.clone(),
        geoip_db: global.geoip_db.clone(),
    })
}

fn server_config(global: &GlobalArgs) -> Result<ServerConfig, CliError> {
    let trusted_proxies =
        parse_trusted_proxies(&global.trusted_proxies).map_err(CliError::Config)?;
    validate_trust_proxy_config(global.trust_proxy, &trusted_proxies).map_err(CliError::Config)?;
    server_config_with_proxies(global, trusted_proxies)
}

async fn serve(mut global: GlobalArgs) -> Result<(), CliError> {
    let ring = build_key_ring(global.master_key.as_deref(), &global.previous_master_keys)
        .map_err(CliError::Config)?;
    if let Some(mut key) = global.master_key.take() {
        key.zeroize();
    }
    global.previous_master_keys.zeroize();
    let ring = Arc::new(ring);
    let config = server_config(&global)?;
    let bind = config.bind.clone();
    let store =
        Arc::new(SeaOrmStore::connect_and_migrate(&config.database_url, Arc::clone(&ring)).await?);
    let state_store = Arc::new(InMemoryStateStore::new());
    let app_state = Arc::new(AppState::new(
        store,
        state_store,
        config,
        &ring,
        global.cookie_secret.as_deref(),
        PasswordHasher::production(),
    )?);
    if let Some(mut secret) = global.cookie_secret.take() {
        secret.zeroize();
    }
    let router = build_router(app_state);
    let listener = TcpListener::bind(&bind).await?;
    let addr = listener.local_addr()?;
    tracing::info!(%addr, "lizen server listening");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::warn!(%error, "failed to listen for Ctrl-C");
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => {
                tracing::warn!(%error, "failed to listen for SIGTERM");
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

async fn init(global: &GlobalArgs, args: &InitArgs) -> Result<(), CliError> {
    let password = args
        .password
        .clone()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            CliError::Config("--password or LIZEN_INIT_PASSWORD is required".to_owned())
        })?;
    let (master_key, generated) = match global.master_key.as_deref() {
        Some(raw) => (parse_master_key(raw).map_err(CliError::Config)?, false),
        None => (
            MasterKey::generate("k1").map_err(|error| CliError::Config(error.to_string()))?,
            true,
        ),
    };
    let master_key_text = format_master_key(&master_key);
    let ring = Arc::new(MasterKeyRing::new(master_key));
    let store =
        Arc::new(SeaOrmStore::connect_and_migrate(&global.database_url, Arc::clone(&ring)).await?);
    let workspaces: Arc<dyn WorkspaceRepo> = store.clone();
    let admins: Arc<dyn AdminRepo> = store.clone();
    let security: Arc<dyn SecurityRepo> = store.clone();
    let state_store: Arc<dyn lizen_domain::StateStore> = Arc::new(InMemoryStateStore::new());
    let service = AdminAuthService::new(workspaces, admins, security, state_store);
    let admin = service
        .bootstrap_admin(&BootstrapAdminInput {
            workspace_slug: args.workspace_slug.clone(),
            workspace_name: args.workspace_name.clone(),
            email: args.email.clone(),
            password,
        })
        .await?;
    if let Some(path) = &args.write_env {
        write_env_file(path, &master_key_text, &global.database_url)?;
        println!("initialized {} and wrote {}", admin.email, path.display());
    } else if generated {
        println!("initialized {}", admin.email);
        println!("LIZEN_MASTER_KEY={master_key_text}");
    } else {
        println!("initialized {}", admin.email);
    }
    Ok(())
}

fn write_env_file(path: &Path, master_key: &str, database_url: &str) -> Result<(), CliError> {
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    writeln!(file, "LIZEN_MASTER_KEY={master_key}")?;
    writeln!(file, "LIZEN_DATABASE_URL={database_url}")?;
    file.flush()?;
    Ok(())
}

async fn migrate(global: &GlobalArgs, args: &MigrateArgs) -> Result<(), CliError> {
    let ring = build_key_ring(global.master_key.as_deref(), &global.previous_master_keys)
        .map_err(CliError::Config)?;
    let store = SeaOrmStore::connect(&global.database_url, Arc::new(ring)).await?;
    if args.status {
        for (name, status) in migration_statuses(&store).await? {
            println!("{name}: {status}");
        }
    } else {
        store.run_migrations().await?;
        println!("migrations applied");
    }
    Ok(())
}

fn is_missing_migration_table(error: &sea_orm::DbErr) -> bool {
    let message = error.to_string().to_ascii_lowercase();
    message.contains("seaql_migrations")
        && (message.contains("no such table")
            || message.contains("does not exist")
            || message.contains("doesn't exist")
            || message.contains("unknown table"))
}

async fn migration_statuses(
    store: &SeaOrmStore,
) -> Result<Vec<(String, MigrationStatus)>, CliError> {
    let db = store.database();
    let statement = Statement::from_string(
        db.get_database_backend(),
        "SELECT version FROM seaql_migrations".to_owned(),
    );
    let applied: HashSet<String> = match db.query_all(statement).await {
        Ok(rows) => {
            let mut versions = HashSet::with_capacity(rows.len());
            for row in rows {
                let version = row
                    .try_get_by_index::<String>(0)
                    .map_err(|error| CliError::Migration(error.to_string()))?;
                versions.insert(version);
            }
            versions
        }
        Err(error) if is_missing_migration_table(&error) => HashSet::new(),
        Err(error) => return Err(CliError::Migration(error.to_string())),
    };
    Ok(lizen_storage::Migrator::get_migration_files()
        .into_iter()
        .map(|migration| {
            let name = migration.name().to_owned();
            let status = if applied.contains(&name) {
                MigrationStatus::Applied
            } else {
                MigrationStatus::Pending
            };
            (name, status)
        })
        .collect())
}

async fn keygen(global: &GlobalArgs, args: &KeygenArgs) -> Result<(), CliError> {
    if args.reencrypt {
        let ring = build_key_ring(global.master_key.as_deref(), &global.previous_master_keys)
            .map_err(CliError::Config)?;
        let store = SeaOrmStore::connect(&global.database_url, Arc::new(ring)).await?;
        let report = store.reencrypt_all_vault_fields().await?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    let key =
        MasterKey::generate(&args.key_id).map_err(|error| CliError::Config(error.to_string()))?;
    println!("{}", format_master_key(&key));
    Ok(())
}

#[derive(Debug, Serialize)]
struct DoctorCheck {
    name: &'static str,
    ok: bool,
    detail: String,
}

#[derive(Debug, Serialize)]
struct DoctorReport {
    ok: bool,
    checks: Vec<DoctorCheck>,
}

#[allow(clippy::too_many_lines)]
async fn doctor(global: &GlobalArgs, args: &DoctorArgs) -> Result<(), CliError> {
    let mut checks = Vec::new();
    let proxy_parse = parse_trusted_proxies(&global.trusted_proxies);
    let trusted_proxies_for_config = proxy_parse
        .as_ref()
        .map_or_else(|_| Vec::new(), Clone::clone);
    let config = server_config_with_proxies(global, trusted_proxies_for_config)?;

    let ring_result = build_key_ring(global.master_key.as_deref(), &global.previous_master_keys);
    let (ring, master_error) = match ring_result {
        Ok(ring) => (Some(Arc::new(ring)), None),
        Err(error) => (None, Some(error)),
    };
    let store_ring = if let Some(ring) = &ring {
        Arc::clone(ring)
    } else {
        let ephemeral = MasterKey::generate("doctor").map_err(|error| {
            CliError::Config(format!("failed to initialize diagnostic key ring: {error}"))
        })?;
        Arc::new(MasterKeyRing::new(ephemeral))
    };

    let store = match SeaOrmStore::connect(&config.database_url, store_ring).await {
        Ok(store) => {
            checks.push(DoctorCheck {
                name: "database",
                ok: true,
                detail: "connected".to_owned(),
            });
            Some(store)
        }
        Err(error) => {
            checks.push(DoctorCheck {
                name: "database",
                ok: false,
                detail: error.to_string(),
            });
            None
        }
    };

    match &store {
        Some(store) => match store.sqlite_wal_enabled().await {
            Ok(Some(true)) => checks.push(DoctorCheck {
                name: "sqlite_wal",
                ok: true,
                detail: "enabled".to_owned(),
            }),
            Ok(Some(false)) => checks.push(DoctorCheck {
                name: "sqlite_wal",
                ok: false,
                detail: "disabled".to_owned(),
            }),
            Ok(None) => checks.push(DoctorCheck {
                name: "sqlite_wal",
                ok: true,
                detail: "not sqlite".to_owned(),
            }),
            Err(error) => checks.push(DoctorCheck {
                name: "sqlite_wal",
                ok: false,
                detail: error.to_string(),
            }),
        },
        None => checks.push(DoctorCheck {
            name: "sqlite_wal",
            ok: false,
            detail: "skipped: database unavailable".to_owned(),
        }),
    }

    match &store {
        Some(store) => match migration_statuses(store).await {
            Ok(migrations) => {
                let pending: Vec<&str> = migrations
                    .iter()
                    .filter(|(_, status)| *status == MigrationStatus::Pending)
                    .map(|(name, _)| name.as_str())
                    .collect();
                if pending.is_empty() {
                    checks.push(DoctorCheck {
                        name: "migrations",
                        ok: true,
                        detail: "all applied".to_owned(),
                    });
                } else {
                    checks.push(DoctorCheck {
                        name: "migrations",
                        ok: false,
                        detail: format!("pending: {}", pending.join(", ")),
                    });
                }
            }
            Err(error) => checks.push(DoctorCheck {
                name: "migrations",
                ok: false,
                detail: error.to_string(),
            }),
        },
        None => checks.push(DoctorCheck {
            name: "migrations",
            ok: false,
            detail: "skipped: database unavailable".to_owned(),
        }),
    }

    match &ring {
        Some(ring) => {
            let context = VaultContext::new("doctor", "self_check", "probe");
            let sealed = vault_seal(ring, &context, b"lizen-doctor-self-check")
                .map_err(|error| CliError::Config(error.to_string()));
            let opened = sealed.and_then(|ciphertext| {
                vault_open(ring, &context, &ciphertext)
                    .map_err(|error| CliError::Config(error.to_string()))
            });
            match opened {
                Ok(plaintext) if &plaintext[..] == b"lizen-doctor-self-check" => {
                    checks.push(DoctorCheck {
                        name: "master_key",
                        ok: true,
                        detail: format!("valid ({})", ring.active_key_id()),
                    });
                }
                Ok(_) => checks.push(DoctorCheck {
                    name: "master_key",
                    ok: false,
                    detail: "self-check plaintext mismatch".to_owned(),
                }),
                Err(error) => checks.push(DoctorCheck {
                    name: "master_key",
                    ok: false,
                    detail: error.to_string(),
                }),
            }
        }
        None => checks.push(DoctorCheck {
            name: "master_key",
            ok: false,
            detail: master_error.unwrap_or_else(|| "master key missing".to_owned()),
        }),
    }

    let proxy_trust_check = match &proxy_parse {
        Err(error) => DoctorCheck {
            name: "proxy_trust",
            ok: false,
            detail: format!("invalid LIZEN_TRUSTED_PROXIES: {error}"),
        },
        Ok(_) if !global.trust_proxy => DoctorCheck {
            name: "proxy_trust",
            ok: true,
            detail: "disabled (direct TCP peer)".to_owned(),
        },
        Ok(proxies) if !proxies.is_empty() => DoctorCheck {
            name: "proxy_trust",
            ok: true,
            detail: format!(
                "enabled ({})",
                proxies
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        },
        Ok(_) => DoctorCheck {
            name: "proxy_trust",
            ok: false,
            detail:
                "trust_proxy=true requires at least one trusted proxy CIDR (LIZEN_TRUSTED_PROXIES)"
                    .to_owned(),
        },
    };
    checks.push(proxy_trust_check);

    let geoip_check = match &config.geoip_db {
        None => DoctorCheck {
            name: "geoip_db",
            ok: true,
            detail: "not configured (GeoIP disabled)".to_owned(),
        },
        Some(path) => match crate::geoip::MmdbGeoIp::from_file(path) {
            Ok(database) => DoctorCheck {
                name: "geoip_db",
                ok: true,
                detail: format!("loaded ({})", database.database_type()),
            },
            Err(error) => DoctorCheck {
                name: "geoip_db",
                ok: false,
                detail: error,
            },
        },
    };
    checks.push(geoip_check);

    match &store {
        Some(store) => match store.count_admins().await {
            Ok(count) if count > 0 => checks.push(DoctorCheck {
                name: "admin_initialized",
                ok: true,
                detail: format!("{count} administrator(s)"),
            }),
            Ok(_) => checks.push(DoctorCheck {
                name: "admin_initialized",
                ok: false,
                detail: "no administrator initialized".to_owned(),
            }),
            Err(error) => checks.push(DoctorCheck {
                name: "admin_initialized",
                ok: false,
                detail: error.to_string(),
            }),
        },
        None => checks.push(DoctorCheck {
            name: "admin_initialized",
            ok: false,
            detail: "skipped: database unavailable".to_owned(),
        }),
    }

    let now_secs = lizen_domain::now_ms().div_euclid(1_000);
    let clock_ok = (946_684_800..=4_102_444_800).contains(&now_secs);
    checks.push(DoctorCheck {
        name: "system_clock",
        ok: clock_ok,
        detail: format!("unix_secs={now_secs}"),
    });

    match &config.ui_dir {
        Some(ui_dir) => match StaticUi::new(Some(ui_dir.clone())) {
            Ok(ui) if ui.is_available() => checks.push(DoctorCheck {
                name: "frontend",
                ok: true,
                detail: "ui-dir".to_owned(),
            }),
            Ok(_) => checks.push(DoctorCheck {
                name: "frontend",
                ok: false,
                detail: "ui-dir unavailable".to_owned(),
            }),
            Err(error) => checks.push(DoctorCheck {
                name: "frontend",
                ok: false,
                detail: error.to_string(),
            }),
        },
        None if StaticUi::embedded_available() => checks.push(DoctorCheck {
            name: "frontend",
            ok: true,
            detail: "embedded".to_owned(),
        }),
        None => checks.push(DoctorCheck {
            name: "frontend",
            ok: false,
            detail: "build with --features embed-ui or set --ui-dir".to_owned(),
        }),
    }

    let ok = checks.iter().all(|check| check.ok);
    let report = DoctorReport { ok, checks };
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for check in &report.checks {
            println!(
                "[{}] {}: {}",
                if check.ok { "OK" } else { "FAIL" },
                check.name,
                check.detail
            );
        }
    }
    if ok {
        Ok(())
    } else {
        Err(CliError::DoctorFailed)
    }
}
