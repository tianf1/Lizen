//! Operational maintenance helpers: health probes, `SQLite` WAL diagnosis, and
//! online vault master-key rotation.

use lizen_domain::{DomainError, DomainResult};
use lizen_proto::{inspect_key_id, vault_reencrypt, VaultContext};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseBackend, EntityTrait, QueryFilter, QueryOrder, Statement,
    TransactionTrait,
};

use crate::entities::admin_users::{Column as AdminColumn, Entity as AdminUsers};
use crate::entities::applications::{Column as ApplicationColumn, Entity as Applications};
use crate::entities::remote_vars::{Column as RemoteVarColumn, Entity as RemoteVars};

use super::{storage_err, SeaOrmStore};

/// Statistics returned by [`SeaOrmStore::reencrypt_all_vault_fields`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReencryptReport {
    /// Master key identifier now protecting all vault fields.
    pub active_key_id: String,
    /// Application rows inspected.
    pub applications_scanned: u64,
    /// Application rows with at least one field re-encrypted under the active key.
    pub applications_reencrypted: u64,
    /// Administrator rows inspected.
    pub admin_users_scanned: u64,
    /// Administrator rows whose TOTP secret was re-encrypted under the active key.
    pub admin_users_reencrypted: u64,
    /// Secret remote variable rows inspected.
    #[serde(default)]
    pub remote_vars_scanned: u64,
    /// Secret remote variable rows whose value was re-encrypted under the active key.
    #[serde(default)]
    pub remote_vars_reencrypted: u64,
}

fn sign_context(app_id: &str) -> VaultContext<'_> {
    VaultContext::new("applications", app_id, "sign_priv_key_enc")
}

fn kex_context(app_id: &str) -> VaultContext<'_> {
    VaultContext::new("applications", app_id, "kex_priv_key_enc")
}

fn totp_context(admin_id: &str) -> VaultContext<'_> {
    VaultContext::new("admin_users", admin_id, "totp_secret_enc")
}

impl SeaOrmStore {
    /// Executes `SELECT 1` to verify database connectivity.
    pub async fn ping(&self) -> DomainResult<()> {
        let backend = self.database().get_database_backend();
        let row = self
            .database()
            .query_one(Statement::from_string(backend, "SELECT 1".to_owned()))
            .await
            .map_err(storage_err)?
            .ok_or_else(|| DomainError::Storage("database ping returned no row".to_owned()))?;
        let value = row.try_get_by_index::<i32>(0).map_err(storage_err)?;
        if value != 1 {
            return Err(DomainError::Storage(
                "database ping returned an unexpected value".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns `Some(true)` when running on `SQLite` with WAL journal mode,
    /// `Some(false)` when running on `SQLite` with another journal mode, and
    /// `Ok(None)` for `PostgreSQL` / `MySQL`.
    pub async fn sqlite_wal_enabled(&self) -> DomainResult<Option<bool>> {
        if self.database().get_database_backend() != DatabaseBackend::Sqlite {
            return Ok(None);
        }
        let row = self
            .database()
            .query_one(Statement::from_string(
                DatabaseBackend::Sqlite,
                "PRAGMA journal_mode".to_owned(),
            ))
            .await
            .map_err(storage_err)?
            .ok_or_else(|| {
                DomainError::Storage("PRAGMA journal_mode returned no row".to_owned())
            })?;
        let mode: String = row.try_get_by_index(0).map_err(storage_err)?;
        Ok(Some(mode.eq_ignore_ascii_case("wal")))
    }

    /// Re-encrypts every envelope-encrypted vault field in one transaction
    /// under the active master key of this store's [`MasterKeyRing`].
    ///
    /// Rows whose ciphertext already carries the active `key_id` are skipped,
    /// making the operation idempotent and safe to re-run.
    #[allow(clippy::too_many_lines)]
    pub async fn reencrypt_all_vault_fields(&self) -> DomainResult<ReencryptReport> {
        let active_key_id = self
            .key_ring()
            .active_key()
            .map_err(DomainError::Crypto)?
            .key_id()
            .to_owned();
        let txn = self.database().begin().await.map_err(storage_err)?;

        let mut applications_scanned = 0_u64;
        let mut applications_reencrypted = 0_u64;
        let app_rows = Applications::find()
            .order_by_asc(ApplicationColumn::Id)
            .all(&txn)
            .await
            .map_err(storage_err)?;
        for row in app_rows {
            applications_scanned = applications_scanned.saturating_add(1);
            let sign_key_id =
                inspect_key_id(&row.sign_priv_key_enc).map_err(DomainError::Crypto)?;
            let kex_key_id = inspect_key_id(&row.kex_priv_key_enc).map_err(DomainError::Crypto)?;
            let new_sign = if sign_key_id == active_key_id {
                None
            } else {
                Some(
                    vault_reencrypt(
                        self.key_ring(),
                        &sign_context(&row.id),
                        &row.sign_priv_key_enc,
                    )
                    .map_err(DomainError::Crypto)?,
                )
            };
            let new_kex = if kex_key_id == active_key_id {
                None
            } else {
                Some(
                    vault_reencrypt(
                        self.key_ring(),
                        &kex_context(&row.id),
                        &row.kex_priv_key_enc,
                    )
                    .map_err(DomainError::Crypto)?,
                )
            };
            if new_sign.is_none() && new_kex.is_none() {
                continue;
            }
            let update_sign = new_sign.is_some();
            let update_kex = new_kex.is_some();
            let mut update = Applications::update_many();
            if let Some(value) = new_sign {
                update = update.col_expr(ApplicationColumn::SignPrivKeyEnc, Expr::value(value));
            }
            if let Some(value) = new_kex {
                update = update.col_expr(ApplicationColumn::KexPrivKeyEnc, Expr::value(value));
            }
            update = update.filter(ApplicationColumn::Id.eq(row.id.clone()));
            if update_sign {
                update = update
                    .filter(ApplicationColumn::SignPrivKeyEnc.eq(row.sign_priv_key_enc.clone()));
            }
            if update_kex {
                update = update
                    .filter(ApplicationColumn::KexPrivKeyEnc.eq(row.kex_priv_key_enc.clone()));
            }
            let updated = update.exec(&txn).await.map_err(storage_err)?;
            if updated.rows_affected != 1 {
                return Err(DomainError::ConcurrentModification {
                    entity: "application",
                });
            }
            applications_reencrypted = applications_reencrypted.saturating_add(1);
        }

        let mut admin_users_scanned = 0_u64;
        let mut admin_users_reencrypted = 0_u64;
        let admin_rows = AdminUsers::find()
            .order_by_asc(AdminColumn::Id)
            .all(&txn)
            .await
            .map_err(storage_err)?;
        for row in admin_rows {
            admin_users_scanned = admin_users_scanned.saturating_add(1);
            let Some(encrypted) = row.totp_secret_enc.as_deref() else {
                continue;
            };
            let key_id = inspect_key_id(encrypted).map_err(DomainError::Crypto)?;
            if key_id == active_key_id {
                continue;
            }
            let replacement = vault_reencrypt(self.key_ring(), &totp_context(&row.id), encrypted)
                .map_err(DomainError::Crypto)?;
            let updated = AdminUsers::update_many()
                .col_expr(AdminColumn::TotpSecretEnc, Expr::value(Some(replacement)))
                .filter(AdminColumn::Id.eq(row.id.clone()))
                .filter(AdminColumn::TotpSecretEnc.eq(encrypted.to_owned()))
                .exec(&txn)
                .await
                .map_err(storage_err)?;
            if updated.rows_affected != 1 {
                return Err(DomainError::ConcurrentModification {
                    entity: "admin_user",
                });
            }
            admin_users_reencrypted = admin_users_reencrypted.saturating_add(1);
        }

        let mut remote_vars_scanned = 0_u64;
        let mut remote_vars_reencrypted = 0_u64;
        let remote_var_rows = RemoteVars::find()
            .filter(RemoteVarColumn::IsSecret.eq(true))
            .order_by_asc(RemoteVarColumn::Id)
            .all(&txn)
            .await
            .map_err(storage_err)?;
        for row in remote_var_rows {
            remote_vars_scanned = remote_vars_scanned.saturating_add(1);
            let key_id = inspect_key_id(&row.value_plain_or_enc).map_err(DomainError::Crypto)?;
            if key_id == active_key_id {
                continue;
            }
            let context = VaultContext::new("remote_vars", &row.id, "value_plain_or_enc");
            let replacement = vault_reencrypt(self.key_ring(), &context, &row.value_plain_or_enc)
                .map_err(DomainError::Crypto)?;
            let updated = RemoteVars::update_many()
                .col_expr(RemoteVarColumn::ValuePlainOrEnc, Expr::value(replacement))
                .filter(RemoteVarColumn::Id.eq(row.id.clone()))
                .filter(RemoteVarColumn::ValuePlainOrEnc.eq(row.value_plain_or_enc.clone()))
                .exec(&txn)
                .await
                .map_err(storage_err)?;
            if updated.rows_affected != 1 {
                return Err(DomainError::ConcurrentModification {
                    entity: "remote_var",
                });
            }
            remote_vars_reencrypted = remote_vars_reencrypted.saturating_add(1);
        }

        txn.commit().await.map_err(storage_err)?;
        Ok(ReencryptReport {
            active_key_id,
            applications_scanned,
            applications_reencrypted,
            admin_users_scanned,
            admin_users_reencrypted,
            remote_vars_scanned,
            remote_vars_reencrypted,
        })
    }
}
