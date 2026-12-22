//! `AdminRepo` implementation with vault-sealed `TOTP` secrets.

use async_trait::async_trait;
use lizen_domain::{now_ms, AdminRepo, AdminUser, DomainError, DomainResult, NewAdminUser};
use lizen_proto::{vault_open, vault_seal, VaultContext};
use sea_orm::sea_query::Expr;
use sea_orm::{ActiveValue::Set, ColumnTrait, EntityTrait, PaginatorTrait as _, QueryFilter};
use uuid::Uuid;

use crate::entities::admin_users::{ActiveModel, Column, Entity};

use super::convert::admin_from_model;
use super::{map_unique_violation, storage_err, SeaOrmStore};

fn totp_context(admin_id: &str) -> VaultContext<'_> {
    VaultContext::new("admin_users", admin_id, "totp_secret_enc")
}

#[async_trait]
impl AdminRepo for SeaOrmStore {
    async fn create_admin(&self, new: &NewAdminUser) -> DomainResult<AdminUser> {
        let admin_id = Uuid::now_v7();
        let admin_id_str = admin_id.to_string();
        let totp_secret_enc = match new.totp_secret.as_deref() {
            Some(secret) if !secret.is_empty() => Some(vault_seal(
                self.key_ring(),
                &totp_context(&admin_id_str),
                secret.as_bytes(),
            )?),
            _ => None,
        };
        let created_at_ms = now_ms();
        let active = ActiveModel {
            id: Set(admin_id_str),
            workspace_id: Set(new.workspace_id.map(|id| id.to_string())),
            email: Set(new.email.clone()),
            password_hash: Set(new.password_hash.clone()),
            role: Set(new.role.as_str().to_owned()),
            totp_secret_enc: Set(totp_secret_enc.clone()),
            passkey_creds_json: Set(new.passkey_creds_json.clone()),
            status: Set(new.status.as_str().to_owned()),
            created_at_ms: Set(created_at_ms),
        };
        Entity::insert(active)
            .exec(self.database())
            .await
            .map_err(|e| map_unique_violation(&e, "admin_user", "email"))?;
        Ok(AdminUser {
            id: admin_id,
            workspace_id: new.workspace_id,
            email: new.email.clone(),
            password_hash: new.password_hash.clone(),
            role: new.role,
            totp_secret_enc,
            passkey_creds_json: new.passkey_creds_json.clone(),
            status: new.status,
            created_at_ms,
        })
    }

    async fn find_admin_by_email(&self, email: &str) -> DomainResult<Option<AdminUser>> {
        let row = Entity::find()
            .filter(Column::Email.eq(email))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(admin_from_model).transpose()
    }

    async fn update_admin_totp_secret(
        &self,
        admin_id: Uuid,
        totp_secret: Option<&str>,
    ) -> DomainResult<()> {
        let admin_id_str = admin_id.to_string();
        let sealed = match totp_secret {
            Some(secret) if !secret.is_empty() => Some(vault_seal(
                self.key_ring(),
                &totp_context(&admin_id_str),
                secret.as_bytes(),
            )?),
            _ => None,
        };
        let result = Entity::update_many()
            .col_expr(Column::TotpSecretEnc, Expr::value(sealed))
            .filter(Column::Id.eq(admin_id_str))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        if result.rows_affected == 0 {
            // Some backends report 0 when the value is unchanged; distinguish
            // a missing row from a no-op update with an explicit lookup.
            let exists = Entity::find_by_id(admin_id.to_string())
                .one(self.database())
                .await
                .map_err(storage_err)?
                .is_some();
            if !exists {
                return Err(DomainError::NotFound {
                    entity: "admin_user",
                });
            }
        }
        Ok(())
    }

    async fn load_admin_totp_secret(&self, admin_id: Uuid) -> DomainResult<Option<String>> {
        let row = Entity::find_by_id(admin_id.to_string())
            .one(self.database())
            .await
            .map_err(storage_err)?
            .ok_or(DomainError::NotFound {
                entity: "admin_user",
            })?;
        let Some(enc) = row.totp_secret_enc else {
            return Ok(None);
        };
        let plaintext = vault_open(self.key_ring(), &totp_context(&row.id), &enc)?;
        let secret = String::from_utf8(plaintext.to_vec())
            .map_err(|_| DomainError::Storage("TOTP secret plaintext is not UTF-8".to_owned()))?;
        Ok(Some(secret))
    }

    async fn find_admin_by_id(&self, admin_id: Uuid) -> DomainResult<Option<AdminUser>> {
        let row = Entity::find_by_id(admin_id.to_string())
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(admin_from_model).transpose()
    }

    async fn update_admin_passkeys(
        &self,
        admin_id: Uuid,
        passkey_creds_json: Option<&str>,
    ) -> DomainResult<()> {
        let result = Entity::update_many()
            .col_expr(
                Column::PasskeyCredsJson,
                Expr::value(passkey_creds_json.map(str::to_owned)),
            )
            .filter(Column::Id.eq(admin_id.to_string()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        if result.rows_affected == 0 {
            let exists = Entity::find_by_id(admin_id.to_string())
                .one(self.database())
                .await
                .map_err(storage_err)?
                .is_some();
            if !exists {
                return Err(DomainError::NotFound {
                    entity: "admin_user",
                });
            }
        }
        Ok(())
    }

    async fn count_admins(&self) -> DomainResult<u64> {
        let count = Entity::find()
            .count(self.database())
            .await
            .map_err(storage_err)?;
        Ok(count)
    }
}
