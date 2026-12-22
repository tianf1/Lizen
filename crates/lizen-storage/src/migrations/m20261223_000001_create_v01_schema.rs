//! Creates the 10 core v0.1 tables plus every unique and composite index
//! defined in `docs/data-model.md` §3.
//!
//! Only cross-database `ColumnDef`/`Table`/`Index` builders are used — no
//! backend-specific DDL (`ENUM`, `JSONB`, `RETURNING`, ...). UUIDs are
//! `CHAR(36)`, timestamps are `BIGINT` UTC milliseconds, enum columns are
//! `VARCHAR` storing stable `snake_case` strings, and `JSON` payloads are `TEXT`.

#![allow(elided_lifetimes_in_paths)]

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub(super) struct Migration;

#[allow(clippy::too_many_lines)]
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.create_table(table_workspaces()).await?;
        manager.create_table(table_admin_users()).await?;
        manager.create_table(table_applications()).await?;
        manager.create_table(table_subjects()).await?;
        manager.create_table(table_entitlements()).await?;
        manager.create_table(table_license_keys()).await?;
        manager.create_table(table_device_bindings()).await?;
        manager.create_table(table_active_sessions()).await?;
        manager.create_table(table_blacklist_entries()).await?;
        manager.create_table(table_audit_logs()).await?;

        for index in vec![
            // workspaces
            unique_index("idx_workspaces_slug", "workspaces", &["slug"]),
            // admin_users
            unique_index("idx_admin_users_email", "admin_users", &["email"]),
            plain_index(
                "idx_admin_users_workspace",
                "admin_users",
                &["workspace_id"],
            ),
            // applications
            unique_index(
                "idx_applications_workspace_slug",
                "applications",
                &["workspace_id", "slug"],
            ),
            // subjects
            unique_index(
                "idx_subjects_app_username",
                "subjects",
                &["app_id", "username"],
            ),
            plain_index(
                "idx_subjects_workspace_app",
                "subjects",
                &["workspace_id", "app_id"],
            ),
            // entitlements
            plain_index(
                "idx_entitlements_app_subject",
                "entitlements",
                &["app_id", "subject_id"],
            ),
            plain_index(
                "idx_entitlements_app_status_expires",
                "entitlements",
                &["app_id", "status", "expires_at_ms"],
            ),
            plain_index(
                "idx_entitlements_workspace_app",
                "entitlements",
                &["workspace_id", "app_id"],
            ),
            // license_keys
            unique_index("idx_license_keys_key_hash", "license_keys", &["key_hash"]),
            plain_index(
                "idx_license_keys_app_batch",
                "license_keys",
                &["app_id", "batch_id"],
            ),
            plain_index(
                "idx_license_keys_app_status",
                "license_keys",
                &["app_id", "status"],
            ),
            plain_index(
                "idx_license_keys_agent_status",
                "license_keys",
                &["agent_id", "status"],
            ),
            plain_index(
                "idx_license_keys_workspace_app",
                "license_keys",
                &["workspace_id", "app_id"],
            ),
            // device_bindings
            plain_index(
                "idx_device_bindings_entitlement_status",
                "device_bindings",
                &["entitlement_id", "status"],
            ),
            plain_index(
                "idx_device_bindings_workspace_app",
                "device_bindings",
                &["workspace_id", "app_id"],
            ),
            // active_sessions
            plain_index(
                "idx_active_sessions_app_state",
                "active_sessions",
                &["app_id", "state"],
            ),
            plain_index(
                "idx_active_sessions_entitlement_state",
                "active_sessions",
                &["entitlement_id", "state"],
            ),
            plain_index(
                "idx_active_sessions_workspace_app",
                "active_sessions",
                &["workspace_id", "app_id"],
            ),
            // blacklist_entries
            plain_index(
                "idx_blacklist_workspace_target",
                "blacklist_entries",
                &["workspace_id", "target_type", "target_value"],
            ),
            plain_index(
                "idx_blacklist_app_target",
                "blacklist_entries",
                &["app_id", "target_type", "target_value"],
            ),
            // audit_logs
            plain_index(
                "idx_audit_logs_workspace_created",
                "audit_logs",
                &["workspace_id", "created_at_ms"],
            ),
            plain_index(
                "idx_audit_logs_app_created",
                "audit_logs",
                &["app_id", "created_at_ms"],
            ),
        ] {
            manager.create_index(index).await?;
        }

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for table in [
            "audit_logs",
            "blacklist_entries",
            "active_sessions",
            "device_bindings",
            "license_keys",
            "entitlements",
            "subjects",
            "applications",
            "admin_users",
            "workspaces",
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

fn plain_index(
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

fn unique_index(
    name: &'static str,
    table: &'static str,
    cols: &[&'static str],
) -> IndexCreateStatement {
    let mut index = Index::create();
    index
        .name(name)
        .table(Alias::new(table))
        .if_not_exists()
        .unique();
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

fn table_workspaces() -> TableCreateStatement {
    Table::create()
        .table(Alias::new("workspaces"))
        .if_not_exists()
        .col(pk_id())
        .col(col("slug").string_len(64).not_null())
        .col(col("name").string_len(128).not_null())
        .col(col("plan_tier").string_len(32).not_null())
        .col(col("quota_json").text().not_null())
        .col(col("status").string_len(32).not_null())
        .col(timestamp_ms("created_at_ms").not_null())
        .to_owned()
}

fn table_admin_users() -> TableCreateStatement {
    Table::create()
        .table(Alias::new("admin_users"))
        .if_not_exists()
        .col(pk_id())
        .col(uuid_col("workspace_id").null())
        .col(col("email").string_len(255).not_null())
        .col(col("password_hash").string_len(255).not_null())
        .col(col("role").string_len(32).not_null())
        .col(col("totp_secret_enc").text().null())
        .col(col("passkey_creds_json").text().null())
        .col(col("status").string_len(32).not_null())
        .col(timestamp_ms("created_at_ms").not_null())
        .foreign_key(&mut fk(
            "fk_admin_users_workspace",
            "admin_users",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .to_owned()
}

fn table_applications() -> TableCreateStatement {
    Table::create()
        .table(Alias::new("applications"))
        .if_not_exists()
        .col(pk_id())
        .col(uuid_col("workspace_id").not_null())
        .col(col("name").string_len(128).not_null())
        .col(col("slug").string_len(64).not_null())
        .col(col("status").string_len(32).not_null())
        .col(col("auth_mode").string_len(32).not_null())
        .col(col("heartbeat_mode").string_len(32).not_null())
        .col(col("heartbeat_interval_sec").integer().not_null())
        .col(col("hwid_match_mode").string_len(16).not_null())
        .col(col("hwid_fuzzy_threshold").small_integer().not_null())
        .col(col("concurrency_policy").string_len(32).not_null())
        .col(col("unbind_max_count").integer().not_null())
        .col(col("unbind_deduct_sec").big_integer().not_null())
        .col(col("offline_lease_max_sec").big_integer().not_null())
        .col(col("sign_pub_key").string_len(64).not_null())
        .col(col("sign_priv_key_enc").text().not_null())
        .col(col("kex_pub_key").string_len(64).not_null())
        .col(col("kex_priv_key_enc").text().not_null())
        .col(col("latest_version").string_len(64).null())
        .col(col("min_supported_version").string_len(64).null())
        .col(col("download_url").string_len(512).null())
        .col(col("announcement_md").text().null())
        .col(timestamp_ms("created_at_ms").not_null())
        .col(timestamp_ms("updated_at_ms").not_null())
        .foreign_key(&mut fk(
            "fk_applications_workspace",
            "applications",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .to_owned()
}

fn table_subjects() -> TableCreateStatement {
    Table::create()
        .table(Alias::new("subjects"))
        .if_not_exists()
        .col(pk_id())
        .col(uuid_col("workspace_id").not_null())
        .col(uuid_col("app_id").not_null())
        .col(col("subject_type").string_len(32).not_null())
        .col(col("username").string_len(128).null())
        .col(col("email").string_len(255).null())
        .col(col("password_hash").string_len(255).null())
        .col(col("status").string_len(32).not_null())
        .col(col("ban_reason").string_len(512).null())
        .col(timestamp_ms("created_at_ms").not_null())
        .col(timestamp_ms("last_login_at_ms").null())
        .foreign_key(&mut fk(
            "fk_subjects_workspace",
            "subjects",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_subjects_application",
            "subjects",
            "app_id",
            "applications",
            ForeignKeyAction::Cascade,
        ))
        .to_owned()
}

fn table_entitlements() -> TableCreateStatement {
    Table::create()
        .table(Alias::new("entitlements"))
        .if_not_exists()
        .col(pk_id())
        .col(uuid_col("workspace_id").not_null())
        .col(uuid_col("app_id").not_null())
        .col(uuid_col("subject_id").not_null())
        .col(col("plan_code").string_len(64).not_null())
        .col(col("kind").string_len(32).not_null())
        .col(timestamp_ms("expires_at_ms").null())
        .col(col("remaining_uses").big_integer().not_null())
        .col(col("max_devices").integer().not_null())
        .col(col("max_concurrent").integer().not_null())
        .col(col("unbind_used_count").integer().not_null())
        .col(col("status").string_len(32).not_null())
        .col(col("custom_meta_json").text().null())
        .col(timestamp_ms("created_at_ms").not_null())
        .col(timestamp_ms("updated_at_ms").not_null())
        .foreign_key(&mut fk(
            "fk_entitlements_workspace",
            "entitlements",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_entitlements_application",
            "entitlements",
            "app_id",
            "applications",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_entitlements_subject",
            "entitlements",
            "subject_id",
            "subjects",
            ForeignKeyAction::Cascade,
        ))
        .to_owned()
}

fn table_license_keys() -> TableCreateStatement {
    Table::create()
        .table(Alias::new("license_keys"))
        .if_not_exists()
        .col(pk_id())
        .col(uuid_col("workspace_id").not_null())
        .col(uuid_col("app_id").not_null())
        .col(col("key_hash").char_len(64).not_null())
        .col(col("key_prefix").string_len(16).not_null())
        .col(uuid_col("batch_id").not_null())
        .col(col("kind").string_len(32).not_null())
        .col(col("grant_duration_sec").big_integer().not_null())
        .col(col("grant_uses").big_integer().not_null())
        .col(col("plan_code").string_len(64).not_null())
        .col(col("max_devices").integer().not_null())
        .col(col("max_concurrent").integer().not_null())
        .col(uuid_col("agent_id").null())
        .col(col("status").string_len(32).not_null())
        .col(uuid_col("redeemed_by_subject_id").null())
        .col(timestamp_ms("redeemed_at_ms").null())
        .col(timestamp_ms("created_at_ms").not_null())
        .foreign_key(&mut fk(
            "fk_license_keys_workspace",
            "license_keys",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_license_keys_application",
            "license_keys",
            "app_id",
            "applications",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_license_keys_redeemed_by",
            "license_keys",
            "redeemed_by_subject_id",
            "subjects",
            ForeignKeyAction::SetNull,
        ))
        .to_owned()
}

fn table_device_bindings() -> TableCreateStatement {
    Table::create()
        .table(Alias::new("device_bindings"))
        .if_not_exists()
        .col(pk_id())
        .col(uuid_col("workspace_id").not_null())
        .col(uuid_col("app_id").not_null())
        .col(uuid_col("entitlement_id").not_null())
        .col(col("factor_hashes_json").text().not_null())
        .col(col("device_label").string_len(128).null())
        .col(col("status").string_len(32).not_null())
        .col(timestamp_ms("first_seen_at_ms").not_null())
        .col(timestamp_ms("last_seen_at_ms").not_null())
        .col(col("last_ip").string_len(64).null())
        .foreign_key(&mut fk(
            "fk_device_bindings_workspace",
            "device_bindings",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_device_bindings_application",
            "device_bindings",
            "app_id",
            "applications",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_device_bindings_entitlement",
            "device_bindings",
            "entitlement_id",
            "entitlements",
            ForeignKeyAction::Cascade,
        ))
        .to_owned()
}

fn table_active_sessions() -> TableCreateStatement {
    Table::create()
        .table(Alias::new("active_sessions"))
        .if_not_exists()
        .col(pk_id())
        .col(uuid_col("workspace_id").not_null())
        .col(uuid_col("app_id").not_null())
        .col(uuid_col("entitlement_id").not_null())
        .col(uuid_col("device_id").not_null())
        .col(col("transport").string_len(32).not_null())
        .col(col("token_hash").char_len(64).not_null())
        .col(col("rotation_seq").integer().not_null())
        .col(col("client_ip").string_len(64).null())
        .col(col("client_version").string_len(64).null())
        .col(col("region_code").string_len(32).null())
        .col(col("state").string_len(16).not_null())
        .col(timestamp_ms("last_heartbeat_at_ms").not_null())
        .col(timestamp_ms("expires_at_ms").not_null())
        .foreign_key(&mut fk(
            "fk_active_sessions_workspace",
            "active_sessions",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_active_sessions_application",
            "active_sessions",
            "app_id",
            "applications",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_active_sessions_entitlement",
            "active_sessions",
            "entitlement_id",
            "entitlements",
            ForeignKeyAction::Cascade,
        ))
        .foreign_key(&mut fk(
            "fk_active_sessions_device",
            "active_sessions",
            "device_id",
            "device_bindings",
            ForeignKeyAction::Cascade,
        ))
        .to_owned()
}

fn table_blacklist_entries() -> TableCreateStatement {
    Table::create()
        .table(Alias::new("blacklist_entries"))
        .if_not_exists()
        .col(pk_id())
        .col(uuid_col("workspace_id").not_null())
        .col(uuid_col("app_id").null())
        .col(col("target_type").string_len(32).not_null())
        .col(col("target_value").string_len(255).not_null())
        .col(col("reason").string_len(512).null())
        .col(timestamp_ms("expires_at_ms").null())
        .col(timestamp_ms("created_at_ms").not_null())
        .foreign_key(&mut fk(
            "fk_blacklist_entries_workspace",
            "blacklist_entries",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .to_owned()
}

fn table_audit_logs() -> TableCreateStatement {
    Table::create()
        .table(Alias::new("audit_logs"))
        .if_not_exists()
        .col(pk_id())
        .col(uuid_col("workspace_id").not_null())
        .col(uuid_col("app_id").null())
        .col(col("actor_type").string_len(16).not_null())
        .col(col("actor_id").string_len(128).null())
        .col(col("event_type").string_len(128).not_null())
        .col(col("ip").string_len(64).null())
        .col(col("region").string_len(64).null())
        .col(col("detail_json").text().null())
        .col(timestamp_ms("created_at_ms").not_null())
        .foreign_key(&mut fk(
            "fk_audit_logs_workspace",
            "audit_logs",
            "workspace_id",
            "workspaces",
            ForeignKeyAction::Cascade,
        ))
        .to_owned()
}
