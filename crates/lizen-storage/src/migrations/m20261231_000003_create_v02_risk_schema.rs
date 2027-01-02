//! Creates the two v0.2 risk engine tables: `risk_rules` and `risk_events`.
//!
//! UUIDs are `CHAR(36)`, timestamps are `BIGINT` UTC milliseconds, booleans are
//! native `BOOLEAN` columns, and JSON evidence is stored as `TEXT`. Every index
//! is guarded by `manager.has_index` so `SQLite`, `PostgreSQL`, and `MySQL` are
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
        manager.create_table(table_risk_rules(backend)).await?;
        manager.create_table(table_risk_events(backend)).await?;

        let index_specs: [(&str, &str, &[&str]); 5] = [
            (
                "risk_rules",
                "idx_risk_rules_workspace_app",
                &["workspace_id", "app_id"],
            ),
            (
                "risk_rules",
                "idx_risk_rules_app_type_enabled",
                &["app_id", "rule_type", "enabled"],
            ),
            (
                "risk_events",
                "idx_risk_events_workspace_app_created",
                &["workspace_id", "app_id", "created_at_ms"],
            ),
            (
                "risk_events",
                "idx_risk_events_app_type_created",
                &["app_id", "rule_type", "created_at_ms"],
            ),
            (
                "risk_events",
                "idx_risk_events_app_subject",
                &["app_id", "subject_id"],
            ),
        ];

        for (table, name, columns) in index_specs {
            if manager.has_index(table, name).await? {
                continue;
            }
            manager
                .create_index(build_index(name, table, columns))
                .await?;
        }
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in ["risk_events", "risk_rules"] {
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
) -> IndexCreateStatement {
    let mut index = Index::create();
    index.name(name).table(Alias::new(table)).if_not_exists();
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

fn table_risk_rules(backend: DbBackend) -> TableCreateStatement {
    let table = Table::create()
        .table(Alias::new("risk_rules"))
        .if_not_exists()
        .col(pk_id())
        .col(uuid_col("workspace_id").not_null())
        .col(uuid_col("app_id").not_null())
        .col(col("name").string_len(128).not_null())
        .col(col("rule_type").string_len(32).not_null())
        .col(col("threshold_json").text().not_null())
        .col(col("action").string_len(16).not_null())
        .col(
            col("enabled")
                .boolean()
                .not_null()
                .default(Value::Bool(Some(true))),
        )
        .col(timestamp_ms("created_at_ms").not_null())
        .col(timestamp_ms("updated_at_ms").not_null())
        .foreign_key(&mut fk(
            "fk_risk_rules_workspace",
            "risk_rules",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_risk_rules_application",
            "risk_rules",
            "app_id",
            "applications",
            ForeignKeyAction::Cascade,
        ))
        .to_owned();
    finish_table(table, backend)
}

fn table_risk_events(backend: DbBackend) -> TableCreateStatement {
    let table = Table::create()
        .table(Alias::new("risk_events"))
        .if_not_exists()
        .col(pk_id())
        .col(uuid_col("workspace_id").not_null())
        .col(uuid_col("app_id").not_null())
        .col(uuid_col("rule_id").null())
        .col(col("rule_type").string_len(32).not_null())
        .col(col("action_taken").string_len(16).not_null())
        .col(uuid_col("subject_id").null())
        .col(uuid_col("entitlement_id").null())
        .col(col("client_ip").string_len(64).null())
        .col(col("region").string_len(64).null())
        .col(col("summary").string_len(256).not_null())
        .col(col("evidence_json").text().not_null())
        .col(timestamp_ms("created_at_ms").not_null())
        .foreign_key(&mut fk(
            "fk_risk_events_workspace",
            "risk_events",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_risk_events_application",
            "risk_events",
            "app_id",
            "applications",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_risk_events_rule",
            "risk_events",
            "rule_id",
            "risk_rules",
            ForeignKeyAction::SetNull,
        ))
        .to_owned();
    finish_table(table, backend)
}

fn finish_table(mut table: TableCreateStatement, backend: DbBackend) -> TableCreateStatement {
    if backend == DbBackend::MySql {
        table.character_set("utf8mb4").collate("utf8mb4_bin");
    }
    table
}
