//! Creates the four v0.2 cloud function tables: `remote_vars`,
//! `cloud_functions`, `cloud_function_revisions`, and `cloud_kv`.
//!
//! Uses only cross-database `ColumnDef`/`Table`/`Index` builders. UUIDs are
//! `CHAR(36)`, timestamps are `BIGINT` UTC milliseconds, booleans are native
//! `BOOLEAN` columns, and `JSON` values are stored as `TEXT`. Index creation is
//! guarded by a catalog lookup so `SQLite`, `PostgreSQL`, and `MySQL` are all
//! idempotent without `CREATE INDEX IF NOT EXISTS`.

#![allow(elided_lifetimes_in_paths)]

use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::sea_query::Value;
use sea_orm_migration::sea_orm::DbBackend;

#[derive(DeriveMigrationName)]
pub(super) struct Migration;

#[allow(clippy::too_many_lines)]
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        manager.create_table(table_remote_vars(backend)).await?;
        manager.create_table(table_cloud_functions(backend)).await?;
        manager
            .create_table(table_cloud_function_revisions(backend))
            .await?;
        manager.create_table(table_cloud_kv(backend)).await?;

        let index_specs: [(&str, &str, &[&str], bool); 8] = [
            (
                "remote_vars",
                "idx_remote_vars_app_key",
                &["app_id", "var_key"],
                true,
            ),
            (
                "remote_vars",
                "idx_remote_vars_workspace_app",
                &["workspace_id", "app_id"],
                false,
            ),
            (
                "cloud_functions",
                "idx_cloud_functions_app_name",
                &["app_id", "name"],
                true,
            ),
            (
                "cloud_functions",
                "idx_cloud_functions_workspace_app",
                &["workspace_id", "app_id"],
                false,
            ),
            (
                "cloud_function_revisions",
                "idx_cloud_fn_revisions_fn_ver",
                &["function_id", "version"],
                true,
            ),
            (
                "cloud_function_revisions",
                "idx_cloud_fn_revisions_workspace_app",
                &["workspace_id", "app_id"],
                false,
            ),
            (
                "cloud_kv",
                "idx_cloud_kv_workspace_app",
                &["workspace_id", "app_id"],
                false,
            ),
            (
                "cloud_kv",
                "idx_cloud_kv_app_expires",
                &["app_id", "expires_at_ms"],
                false,
            ),
        ];

        for (table, name, columns, unique) in index_specs {
            if manager.has_index(table, name).await? {
                continue;
            }
            manager
                .create_index(build_index(name, table, columns, unique))
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in [
            "cloud_kv",
            "cloud_function_revisions",
            "cloud_functions",
            "remote_vars",
        ] {
            manager
                .drop_table(
                    Table::drop()
                        .table(Alias::new(table))
                        .if_exists()
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}

fn col(name: &'static str) -> ColumnDef {
    ColumnDef::new(Alias::new(name))
}

fn pk_id() -> ColumnDef {
    let mut c = col("id");
    c.char_len(36).not_null().primary_key();
    c
}

fn uuid_col(name: &'static str) -> ColumnDef {
    let mut c = col(name);
    c.char_len(36);
    c
}

fn timestamp_ms(name: &'static str) -> ColumnDef {
    let mut c = col(name);
    c.big_integer();
    c
}

fn build_index(
    name: &'static str,
    table: &'static str,
    cols: &[&'static str],
    unique: bool,
) -> IndexCreateStatement {
    let mut index = Index::create();
    index.name(name).table(Alias::new(table)).if_not_exists();
    if unique {
        index.unique();
    }
    for column in cols {
        index.col(Alias::new(*column));
    }
    index.clone()
}

fn fk(
    name: &'static str,
    from_table: &'static str,
    from_col: &'static str,
    to_table: &'static str,
    on_delete: ForeignKeyAction,
) -> ForeignKeyCreateStatement {
    ForeignKey::create()
        .name(name)
        .from(Alias::new(from_table), Alias::new(from_col))
        .to(Alias::new(to_table), Alias::new("id"))
        .on_delete(on_delete)
        .to_owned()
}

fn table_remote_vars(backend: DbBackend) -> TableCreateStatement {
    let table = Table::create()
        .table(Alias::new("remote_vars"))
        .if_not_exists()
        .col(pk_id())
        .col(uuid_col("workspace_id").not_null())
        .col(uuid_col("app_id").not_null())
        .col(col("var_key").string_len(128).not_null())
        .col(
            col("is_secret")
                .boolean()
                .not_null()
                .default(Value::Bool(Some(false))),
        )
        .col(col("value_plain_or_enc").text().not_null())
        .col(
            col("require_auth")
                .boolean()
                .not_null()
                .default(Value::Bool(Some(true))),
        )
        .col(
            col("server_only")
                .boolean()
                .not_null()
                .default(Value::Bool(Some(false))),
        )
        .col(col("description").string_len(256).null())
        .col(timestamp_ms("created_at_ms").not_null())
        .col(timestamp_ms("updated_at_ms").not_null())
        .foreign_key(&mut fk(
            "fk_remote_vars_workspace",
            "remote_vars",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_remote_vars_application",
            "remote_vars",
            "app_id",
            "applications",
            ForeignKeyAction::Cascade,
        ))
        .to_owned();
    finish_table(table, backend)
}

fn table_cloud_functions(backend: DbBackend) -> TableCreateStatement {
    let table = Table::create()
        .table(Alias::new("cloud_functions"))
        .if_not_exists()
        .col(pk_id())
        .col(uuid_col("workspace_id").not_null())
        .col(uuid_col("app_id").not_null())
        .col(col("name").string_len(64).not_null())
        .col(col("description").string_len(256).null())
        .col(col("code_js").text().not_null())
        .col(
            col("memory_limit_mb")
                .integer()
                .not_null()
                .default(Value::Int(Some(8))),
        )
        .col(
            col("timeout_ms")
                .integer()
                .not_null()
                .default(Value::Int(Some(100))),
        )
        .col(
            col("enabled")
                .boolean()
                .not_null()
                .default(Value::Bool(Some(true))),
        )
        .col(
            col("version")
                .integer()
                .not_null()
                .default(Value::Int(Some(1))),
        )
        .col(timestamp_ms("created_at_ms").not_null())
        .col(timestamp_ms("updated_at_ms").not_null())
        .foreign_key(&mut fk(
            "fk_cloud_functions_workspace",
            "cloud_functions",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_cloud_functions_application",
            "cloud_functions",
            "app_id",
            "applications",
            ForeignKeyAction::Cascade,
        ))
        .to_owned();
    finish_table(table, backend)
}

fn table_cloud_function_revisions(backend: DbBackend) -> TableCreateStatement {
    let table = Table::create()
        .table(Alias::new("cloud_function_revisions"))
        .if_not_exists()
        .col(pk_id())
        .col(uuid_col("workspace_id").not_null())
        .col(uuid_col("app_id").not_null())
        .col(uuid_col("function_id").not_null())
        .col(col("version").integer().not_null())
        .col(col("code_js").text().not_null())
        .col(col("memory_limit_mb").integer().not_null())
        .col(col("timeout_ms").integer().not_null())
        .col(uuid_col("created_by_admin_id").null())
        .col(timestamp_ms("created_at_ms").not_null())
        .foreign_key(&mut fk(
            "fk_cloud_fn_revisions_workspace",
            "cloud_function_revisions",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_cloud_fn_revisions_application",
            "cloud_function_revisions",
            "app_id",
            "applications",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_cloud_fn_revisions_function",
            "cloud_function_revisions",
            "function_id",
            "cloud_functions",
            ForeignKeyAction::Cascade,
        ))
        .to_owned();
    finish_table(table, backend)
}

fn table_cloud_kv(backend: DbBackend) -> TableCreateStatement {
    let mut table = Table::create()
        .table(Alias::new("cloud_kv"))
        .if_not_exists()
        .col(uuid_col("workspace_id").not_null())
        .col(uuid_col("app_id").not_null())
        .col(col("kv_key").string_len(128).not_null())
        .col(col("kv_value_json").text().not_null())
        .col(timestamp_ms("expires_at_ms").null())
        .col(timestamp_ms("updated_at_ms").not_null())
        .foreign_key(&mut fk(
            "fk_cloud_kv_workspace",
            "cloud_kv",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_cloud_kv_application",
            "cloud_kv",
            "app_id",
            "applications",
            ForeignKeyAction::Cascade,
        ))
        .to_owned();
    let mut pk = Index::create();
    pk.col(Alias::new("app_id")).col(Alias::new("kv_key"));
    table.primary_key(&mut pk);
    finish_table(table, backend)
}

fn finish_table(mut table: TableCreateStatement, backend: DbBackend) -> TableCreateStatement {
    if backend == DbBackend::MySql {
        table.character_set("utf8mb4").collate("utf8mb4_bin");
    }
    table
}
