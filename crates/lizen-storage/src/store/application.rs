//! `ApplicationRepo` implementation with automatic key generation and
//! field-bound envelope encryption of both private keys.

use async_trait::async_trait;
use lizen_domain::{auth_mode_to_db, hwid_match_mode_to_db, transport_mode_to_db};
use lizen_domain::{
    now_ms, Application, ApplicationPolicyUpdate, ApplicationRepo, DomainError, DomainResult,
    NewApplication,
};
use lizen_proto::{
    vault_open, vault_seal, AppKexKeypair, AppSignKeypair, HwidMatchMode, ProtoError, VaultContext,
};
use sea_orm::sea_query::Expr;
use sea_orm::{ActiveValue::Set, ColumnTrait, EntityTrait, QueryFilter, QueryOrder};
use uuid::Uuid;

use crate::entities::applications::{ActiveModel, Column, Entity, Model};

use super::convert::application_from_model;
use super::{map_unique_violation, storage_err, SeaOrmStore};

fn sign_context(app_id: &str) -> VaultContext<'_> {
    VaultContext::new("applications", app_id, "sign_priv_key_enc")
}

fn kex_context(app_id: &str) -> VaultContext<'_> {
    VaultContext::new("applications", app_id, "kex_priv_key_enc")
}

/// Computes the single authoritative fuzzy threshold persisted in
/// `applications.hwid_fuzzy_threshold` and validates both the embedded and the
/// explicit threshold so an invalid value can never bypass validation.
fn effective_hwid_threshold(mode: HwidMatchMode, explicit: i16) -> DomainResult<i16> {
    if !(1..=100).contains(&explicit) {
        return Err(DomainError::InvalidInput(
            "hwid_fuzzy_threshold must be within 1..=100".to_owned(),
        ));
    }
    match mode {
        HwidMatchMode::Strict => Ok(explicit),
        HwidMatchMode::Fuzzy { threshold_pct } => {
            let embedded = i16::from(threshold_pct);
            if !(1..=100).contains(&embedded) {
                return Err(DomainError::InvalidInput(
                    "hwid_match_mode fuzzy threshold_pct must be within 1..=100".to_owned(),
                ));
            }
            Ok(embedded)
        }
    }
}

#[async_trait]
impl ApplicationRepo for SeaOrmStore {
    async fn create_application(&self, new: &NewApplication) -> DomainResult<Application> {
        if new.slug.trim().is_empty() || new.name.trim().is_empty() {
            return Err(DomainError::InvalidInput(
                "application name and slug must not be empty".to_owned(),
            ));
        }

        let app_id = Uuid::now_v7();
        let app_id_str = app_id.to_string();

        // Generate fresh keypairs; secret bytes stay in zeroizing buffers and
        // are sealed with AAD bound to (applications, app_id, column).
        let sign_keypair = AppSignKeypair::generate();
        let kex_keypair = AppKexKeypair::generate();

        let sign_secret = sign_keypair.to_secret_bytes();
        let sign_priv_key_enc = vault_seal(
            self.key_ring(),
            &sign_context(&app_id_str),
            &sign_secret[..],
        )?;
        let kex_secret = kex_keypair.to_secret_bytes();
        let kex_priv_key_enc =
            vault_seal(self.key_ring(), &kex_context(&app_id_str), &kex_secret[..])?;

        let sign_pub_key = sign_keypair.public_key().to_base64url();
        let kex_pub_key = kex_keypair.public_key().to_base64url();

        let timestamp = now_ms();
        let hwid_fuzzy_threshold =
            effective_hwid_threshold(new.hwid_match_mode, new.hwid_fuzzy_threshold)?;

        let active = ActiveModel {
            id: Set(app_id_str),
            workspace_id: Set(new.workspace_id.to_string()),
            name: Set(new.name.clone()),
            slug: Set(new.slug.clone()),
            status: Set(new.status.as_str().to_owned()),
            auth_mode: Set(auth_mode_to_db(new.auth_mode).to_owned()),
            heartbeat_mode: Set(transport_mode_to_db(new.heartbeat_mode).to_owned()),
            heartbeat_interval_sec: Set(new.heartbeat_interval_sec),
            hwid_match_mode: Set(hwid_match_mode_to_db(new.hwid_match_mode).to_owned()),
            hwid_fuzzy_threshold: Set(hwid_fuzzy_threshold),
            concurrency_policy: Set(new.concurrency_policy.as_str().to_owned()),
            unbind_max_count: Set(new.unbind_max_count),
            unbind_deduct_sec: Set(new.unbind_deduct_sec),
            offline_lease_max_sec: Set(new.offline_lease_max_sec),
            sign_pub_key: Set(sign_pub_key.clone()),
            sign_priv_key_enc: Set(sign_priv_key_enc),
            kex_pub_key: Set(kex_pub_key.clone()),
            kex_priv_key_enc: Set(kex_priv_key_enc),
            latest_version: Set(new.latest_version.clone()),
            min_supported_version: Set(new.min_supported_version.clone()),
            download_url: Set(new.download_url.clone()),
            announcement_md: Set(new.announcement_md.clone()),
            created_at_ms: Set(timestamp),
            updated_at_ms: Set(timestamp),
        };

        Entity::insert(active)
            .exec(self.database())
            .await
            .map_err(|e| map_unique_violation(&e, "application", "slug"))?;

        Ok(Application {
            id: app_id,
            workspace_id: new.workspace_id,
            name: new.name.clone(),
            slug: new.slug.clone(),
            status: new.status,
            auth_mode: new.auth_mode,
            heartbeat_mode: new.heartbeat_mode,
            heartbeat_interval_sec: new.heartbeat_interval_sec,
            hwid_match_mode: new.hwid_match_mode,
            hwid_fuzzy_threshold,
            concurrency_policy: new.concurrency_policy,
            unbind_max_count: new.unbind_max_count,
            unbind_deduct_sec: new.unbind_deduct_sec,
            offline_lease_max_sec: new.offline_lease_max_sec,
            sign_pub_key,
            kex_pub_key,
            latest_version: new.latest_version.clone(),
            min_supported_version: new.min_supported_version.clone(),
            download_url: new.download_url.clone(),
            announcement_md: new.announcement_md.clone(),
            created_at_ms: timestamp,
            updated_at_ms: timestamp,
        })
    }

    async fn find_application(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
    ) -> DomainResult<Option<Application>> {
        let row = Entity::find_by_id(app_id.to_string())
            .filter(Column::WorkspaceId.eq(workspace_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(application_from_model).transpose()
    }

    async fn find_application_by_slug(
        &self,
        workspace_id: Uuid,
        slug: &str,
    ) -> DomainResult<Option<Application>> {
        let row = Entity::find()
            .filter(Column::WorkspaceId.eq(workspace_id.to_string()))
            .filter(Column::Slug.eq(slug))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(application_from_model).transpose()
    }

    async fn load_app_keypairs(
        &self,
        app_id: Uuid,
    ) -> DomainResult<(AppSignKeypair, AppKexKeypair)> {
        let row = Entity::find_by_id(app_id.to_string())
            .one(self.database())
            .await
            .map_err(storage_err)?
            .ok_or(DomainError::NotFound {
                entity: "application",
            })?;

        let sign_plaintext = vault_open(
            self.key_ring(),
            &sign_context(&row.id),
            &row.sign_priv_key_enc,
        )?;
        let sign_keypair = AppSignKeypair::from_slice(&sign_plaintext)?;

        let kex_plaintext = vault_open(
            self.key_ring(),
            &kex_context(&row.id),
            &row.kex_priv_key_enc,
        )?;
        let kex_keypair = AppKexKeypair::from_slice(&kex_plaintext)?;

        // Detect row-level tampering or key/ciphertext mix-ups: the decrypted
        // keypairs must reproduce the public keys stored alongside them.
        if sign_keypair.public_key().to_base64url() != row.sign_pub_key
            || kex_keypair.public_key().to_base64url() != row.kex_pub_key
        {
            return Err(DomainError::Crypto(ProtoError::InvalidKey(
                "decrypted application keypair does not match stored public key",
            )));
        }

        Ok((sign_keypair, kex_keypair))
    }

    #[allow(clippy::too_many_lines)]
    async fn update_application_policy(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        update: &ApplicationPolicyUpdate,
    ) -> DomainResult<Application> {
        let existing =
            self.find_application(workspace_id, app_id)
                .await?
                .ok_or(DomainError::NotFound {
                    entity: "application",
                })?;
        if let Some(interval) = update.heartbeat_interval_sec {
            if interval <= 0 {
                return Err(DomainError::InvalidInput(
                    "heartbeat_interval_sec must be positive".to_owned(),
                ));
            }
        }

        // Resolve a single effective threshold update up front. Only one
        // `hwid_fuzzy_threshold = ?` assignment is ever emitted (PostgreSQL
        // rejects duplicate assignments to the same column in one UPDATE).
        let mut hwid_mode_col: Option<&'static str> = None;
        let mut hwid_threshold_update: Option<i16> = update.hwid_fuzzy_threshold;
        if let Some(mode) = update.hwid_match_mode {
            hwid_mode_col = Some(hwid_match_mode_to_db(mode));
            if let HwidMatchMode::Fuzzy { threshold_pct } = mode {
                let embedded = i16::from(threshold_pct);
                if !(1..=100).contains(&embedded) {
                    return Err(DomainError::InvalidInput(
                        "hwid_match_mode fuzzy threshold_pct must be within 1..=100".to_owned(),
                    ));
                }
                if hwid_threshold_update.is_none() {
                    hwid_threshold_update = Some(embedded);
                }
            }
        }
        if let Some(threshold) = hwid_threshold_update {
            if !(1..=100).contains(&threshold) {
                return Err(DomainError::InvalidInput(
                    "hwid_fuzzy_threshold must be within 1..=100".to_owned(),
                ));
            }
        }

        let mut statement = Entity::update_many();
        if let Some(mode) = update.auth_mode {
            statement = statement.col_expr(
                Column::AuthMode,
                Expr::value(auth_mode_to_db(mode).to_owned()),
            );
        }
        if let Some(mode) = update.heartbeat_mode {
            statement = statement.col_expr(
                Column::HeartbeatMode,
                Expr::value(transport_mode_to_db(mode).to_owned()),
            );
        }
        if let Some(interval) = update.heartbeat_interval_sec {
            statement = statement.col_expr(Column::HeartbeatIntervalSec, Expr::value(interval));
        }
        if let Some(mode) = hwid_mode_col {
            statement = statement.col_expr(Column::HwidMatchMode, Expr::value(mode.to_owned()));
        }
        if let Some(threshold) = hwid_threshold_update {
            statement = statement.col_expr(Column::HwidFuzzyThreshold, Expr::value(threshold));
        }
        if let Some(policy) = update.concurrency_policy {
            statement = statement.col_expr(
                Column::ConcurrencyPolicy,
                Expr::value(policy.as_str().to_owned()),
            );
        }
        if let Some(count) = update.unbind_max_count {
            if count < 0 {
                return Err(DomainError::InvalidInput(
                    "unbind_max_count must not be negative".to_owned(),
                ));
            }
            statement = statement.col_expr(Column::UnbindMaxCount, Expr::value(count));
        }
        if let Some(deduct) = update.unbind_deduct_sec {
            if deduct < 0 {
                return Err(DomainError::InvalidInput(
                    "unbind_deduct_sec must not be negative".to_owned(),
                ));
            }
            statement = statement.col_expr(Column::UnbindDeductSec, Expr::value(deduct));
        }
        if let Some(max_lease) = update.offline_lease_max_sec {
            if max_lease < 0 {
                return Err(DomainError::InvalidInput(
                    "offline_lease_max_sec must not be negative".to_owned(),
                ));
            }
            statement = statement.col_expr(Column::OfflineLeaseMaxSec, Expr::value(max_lease));
        }
        if let Some(version) = &update.latest_version {
            statement = statement.col_expr(Column::LatestVersion, Expr::value(version.clone()));
        }
        if let Some(version) = &update.min_supported_version {
            statement =
                statement.col_expr(Column::MinSupportedVersion, Expr::value(version.clone()));
        }
        if let Some(url) = &update.download_url {
            statement = statement.col_expr(Column::DownloadUrl, Expr::value(url.clone()));
        }
        if let Some(markdown) = &update.announcement_md {
            statement = statement.col_expr(Column::AnnouncementMd, Expr::value(markdown.clone()));
        }
        statement = statement.col_expr(Column::UpdatedAtMs, Expr::value(now_ms()));

        statement
            .filter(Column::Id.eq(existing.id.to_string()))
            .filter(Column::WorkspaceId.eq(workspace_id.to_string()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;

        // Row counts may report 0 when values are unchanged on some backends;
        // a missing row is surfaced by the re-read below.
        let row: Model = Entity::find_by_id(app_id.to_string())
            .filter(Column::WorkspaceId.eq(workspace_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?
            .ok_or(DomainError::NotFound {
                entity: "application",
            })?;
        application_from_model(row)
    }

    async fn find_application_by_id(&self, app_id: Uuid) -> DomainResult<Option<Application>> {
        let row = Entity::find_by_id(app_id.to_string())
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(application_from_model).transpose()
    }

    async fn list_applications(&self, workspace_id: Uuid) -> DomainResult<Vec<Application>> {
        let rows = Entity::find()
            .filter(Column::WorkspaceId.eq(workspace_id.to_string()))
            .order_by_asc(Column::CreatedAtMs)
            .order_by_asc(Column::Id)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(application_from_model).collect()
    }
}
