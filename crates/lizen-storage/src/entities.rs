//! `SeaORM` entities for the v0.1 core schema (10 tables).
//!
//! `UUID` columns are mapped as fixed-length `String`s (schema type
//! `CHAR(36)`), timestamps as `i64` UTC milliseconds, and every enum as its
//! stable `snake_case` string. This keeps behaviour identical on `SQLite`,
//! `PostgreSQL`, and `MySQL` without any backend-specific column types.

#![allow(clippy::wildcard_imports)]

pub mod workspaces {
    use sea_orm::entity::prelude::*;

    /// `workspaces` row.
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "workspaces")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        pub slug: String,
        pub name: String,
        pub plan_tier: String,
        #[sea_orm(column_type = "Text")]
        pub quota_json: String,
        pub status: String,
        pub created_at_ms: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod admin_users {
    use sea_orm::entity::prelude::*;

    /// `admin_users` row. `totp_secret_enc` is vault ciphertext only.
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "admin_users")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: Option<String>,
        pub email: String,
        pub password_hash: String,
        pub role: String,
        #[sea_orm(column_type = "Text")]
        pub totp_secret_enc: Option<String>,
        #[sea_orm(column_type = "Text")]
        pub passkey_creds_json: Option<String>,
        pub status: String,
        pub created_at_ms: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod applications {
    use sea_orm::entity::prelude::*;

    /// `applications` row. `sign_priv_key_enc` / `kex_priv_key_enc` are vault
    /// ciphertext only.
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "applications")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: String,
        pub name: String,
        pub slug: String,
        pub status: String,
        pub auth_mode: String,
        pub heartbeat_mode: String,
        pub heartbeat_interval_sec: i32,
        pub hwid_match_mode: String,
        pub hwid_fuzzy_threshold: i16,
        pub concurrency_policy: String,
        pub unbind_max_count: i32,
        pub unbind_deduct_sec: i64,
        pub offline_lease_max_sec: i64,
        pub sign_pub_key: String,
        #[sea_orm(column_type = "Text")]
        pub sign_priv_key_enc: String,
        pub kex_pub_key: String,
        #[sea_orm(column_type = "Text")]
        pub kex_priv_key_enc: String,
        pub latest_version: Option<String>,
        pub min_supported_version: Option<String>,
        pub download_url: Option<String>,
        #[sea_orm(column_type = "Text")]
        pub announcement_md: Option<String>,
        pub created_at_ms: i64,
        pub updated_at_ms: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod subjects {
    use sea_orm::entity::prelude::*;

    /// `subjects` row.
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "subjects")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub app_id: String,
        pub subject_type: String,
        pub username: Option<String>,
        pub email: Option<String>,
        pub password_hash: Option<String>,
        pub status: String,
        pub ban_reason: Option<String>,
        pub created_at_ms: i64,
        pub last_login_at_ms: Option<i64>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod entitlements {
    use sea_orm::entity::prelude::*;

    /// `entitlements` row.
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "entitlements")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub app_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub subject_id: String,
        pub plan_code: String,
        pub kind: String,
        pub expires_at_ms: Option<i64>,
        pub remaining_uses: i64,
        pub max_devices: i32,
        pub max_concurrent: i32,
        pub unbind_used_count: i32,
        pub status: String,
        #[sea_orm(column_type = "Text")]
        pub custom_meta_json: Option<String>,
        pub created_at_ms: i64,
        pub updated_at_ms: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod license_keys {
    use sea_orm::entity::prelude::*;

    /// `license_keys` row. Only the salted hash and display prefix are stored.
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "license_keys")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub app_id: String,
        #[sea_orm(column_type = "Char(Some(64))")]
        pub key_hash: String,
        pub key_prefix: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub batch_id: String,
        pub kind: String,
        pub grant_duration_sec: i64,
        pub grant_uses: i64,
        pub plan_code: String,
        pub max_devices: i32,
        pub max_concurrent: i32,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub agent_id: Option<String>,
        pub status: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub redeemed_by_subject_id: Option<String>,
        pub redeemed_at_ms: Option<i64>,
        pub created_at_ms: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod device_bindings {
    use sea_orm::entity::prelude::*;

    /// `device_bindings` row.
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "device_bindings")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub app_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub entitlement_id: String,
        #[sea_orm(column_type = "Text")]
        pub factor_hashes_json: String,
        pub device_label: Option<String>,
        pub status: String,
        pub first_seen_at_ms: i64,
        pub last_seen_at_ms: i64,
        pub last_ip: Option<String>,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod active_sessions {
    use sea_orm::entity::prelude::*;

    /// `active_sessions` row.
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "active_sessions")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub app_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub entitlement_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub device_id: String,
        pub transport: String,
        #[sea_orm(column_type = "Char(Some(64))")]
        pub token_hash: String,
        pub rotation_seq: i32,
        pub client_ip: Option<String>,
        pub client_version: Option<String>,
        pub region_code: Option<String>,
        pub state: String,
        pub last_heartbeat_at_ms: i64,
        pub expires_at_ms: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod blacklist_entries {
    use sea_orm::entity::prelude::*;

    /// `blacklist_entries` row.
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "blacklist_entries")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub app_id: Option<String>,
        pub target_type: String,
        pub target_value: String,
        pub reason: Option<String>,
        pub expires_at_ms: Option<i64>,
        pub created_at_ms: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod audit_logs {
    use sea_orm::entity::prelude::*;

    /// `audit_logs` row (append-only).
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "audit_logs")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub app_id: Option<String>,
        pub actor_type: String,
        pub actor_id: Option<String>,
        pub event_type: String,
        pub ip: Option<String>,
        pub region: Option<String>,
        #[sea_orm(column_type = "Text")]
        pub detail_json: Option<String>,
        pub created_at_ms: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod remote_vars {
    use sea_orm::entity::prelude::*;

    /// `remote_vars` row. `value_plain_or_enc` is vault ciphertext when
    /// `is_secret` is true and plaintext otherwise.
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "remote_vars")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub app_id: String,
        pub var_key: String,
        pub is_secret: bool,
        #[sea_orm(column_type = "Text")]
        pub value_plain_or_enc: String,
        pub require_auth: bool,
        pub server_only: bool,
        pub description: Option<String>,
        pub created_at_ms: i64,
        pub updated_at_ms: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod cloud_functions {
    use sea_orm::entity::prelude::*;

    /// `cloud_functions` row (current version of one cloud function).
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "cloud_functions")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub app_id: String,
        pub name: String,
        pub description: Option<String>,
        #[sea_orm(column_type = "Text")]
        pub code_js: String,
        pub memory_limit_mb: i32,
        pub timeout_ms: i32,
        pub enabled: bool,
        pub version: i32,
        pub created_at_ms: i64,
        pub updated_at_ms: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod cloud_function_revisions {
    use sea_orm::entity::prelude::*;

    /// `cloud_function_revisions` row (immutable version history).
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "cloud_function_revisions")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub app_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub function_id: String,
        pub version: i32,
        #[sea_orm(column_type = "Text")]
        pub code_js: String,
        pub memory_limit_mb: i32,
        pub timeout_ms: i32,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub created_by_admin_id: Option<String>,
        pub created_at_ms: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod cloud_kv {
    use sea_orm::entity::prelude::*;

    /// `cloud_kv` row with composite primary key `(app_id, kv_key)`.
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "cloud_kv")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub app_id: String,
        #[sea_orm(primary_key, auto_increment = false)]
        pub kv_key: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: String,
        #[sea_orm(column_type = "Text")]
        pub kv_value_json: String,
        pub expires_at_ms: Option<i64>,
        pub updated_at_ms: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod risk_rules {
    use sea_orm::entity::prelude::*;

    /// `risk_rules` row. `threshold_json` stores a strongly-typed
    /// `RiskThreshold` object matching `rule_type`.
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "risk_rules")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub app_id: String,
        pub name: String,
        pub rule_type: String,
        #[sea_orm(column_type = "Text")]
        pub threshold_json: String,
        pub action: String,
        pub enabled: bool,
        pub created_at_ms: i64,
        pub updated_at_ms: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub mod risk_events {
    use sea_orm::entity::prelude::*;

    /// `risk_events` row (append-only).
    #[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
    #[sea_orm(table_name = "risk_events")]
    pub struct Model {
        #[sea_orm(primary_key, auto_increment = false)]
        #[sea_orm(column_type = "Char(Some(36))")]
        pub id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub workspace_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub app_id: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub rule_id: Option<String>,
        pub rule_type: String,
        pub action_taken: String,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub subject_id: Option<String>,
        #[sea_orm(column_type = "Char(Some(36))")]
        pub entitlement_id: Option<String>,
        pub client_ip: Option<String>,
        pub region: Option<String>,
        pub summary: String,
        #[sea_orm(column_type = "Text")]
        pub evidence_json: String,
        pub created_at_ms: i64,
    }

    #[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
    pub enum Relation {}

    impl ActiveModelBehavior for ActiveModel {}
}

pub use active_sessions as active_session;
pub use admin_users as admin_user;
pub use applications as application;
pub use audit_logs as audit_log;
pub use blacklist_entries as blacklist_entry;
pub use cloud_function_revisions as cloud_function_revision;
pub use cloud_functions as cloud_function;
pub use device_bindings as device_binding;
pub use entitlements as entitlement;
pub use license_keys as license_key;
pub use remote_vars as remote_var;
pub use risk_events as risk_event;
pub use risk_rules as risk_rule;
pub use subjects as subject;
pub use workspaces as workspace;
