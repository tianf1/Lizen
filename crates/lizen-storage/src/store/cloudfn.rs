//! `CloudFnRepo` implementation: vault-sealed remote variables, versioned cloud
//! functions with immutable revision history, and application-scoped `KV`.

use async_trait::async_trait;
use lizen_domain::{
    now_ms, valid_cloud_kv_key, CloudFnRepo, CloudFunction, CloudFunctionRevision, CloudKvEntry,
    CreateCloudFunction, DomainError, DomainResult, RemoteVar, UpdateCloudFunction,
    UpsertRemoteVar, CLOUD_FUNCTION_MEMORY_MAX_MB, CLOUD_FUNCTION_MEMORY_MIN_MB,
    CLOUD_FUNCTION_TIMEOUT_MAX_MS, CLOUD_FUNCTION_TIMEOUT_MIN_MS, CLOUD_KV_MAX_VALUE_BYTES,
};
use lizen_proto::{vault_open, vault_seal, VaultContext};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveValue::Set, ColumnTrait, Condition, ConnectionTrait, DbBackend, EntityTrait,
    PaginatorTrait as _, QueryFilter, QueryOrder, QuerySelect, TransactionTrait,
};
use uuid::Uuid;

use crate::entities::applications::{Column as ApplicationColumn, Entity as Applications};
use crate::entities::cloud_function_revisions::{
    ActiveModel as RevisionActive, Column as RevisionColumn, Entity as Revisions,
    Model as RevisionModel,
};
use crate::entities::cloud_functions::{
    ActiveModel as FunctionActive, Column as FunctionColumn, Entity as Functions,
    Model as FunctionModel,
};
use crate::entities::cloud_kv::{
    ActiveModel as KvActive, Column as KvColumn, Entity as CloudKv, Model as KvModel,
};
use crate::entities::remote_vars::{
    ActiveModel as RemoteVarActive, Column as RemoteVarColumn, Entity as RemoteVars,
    Model as RemoteVarModel,
};

use super::{map_unique_violation, storage_err, SeaOrmStore};

fn value_context(id: &str) -> VaultContext<'_> {
    VaultContext::new("remote_vars", id, "value_plain_or_enc")
}

fn parse_uuid(raw: &str, column: &str) -> DomainResult<Uuid> {
    Uuid::parse_str(raw).map_err(|_| DomainError::Storage(format!("invalid {column}: {raw}")))
}

fn remote_var_from_model(store: &SeaOrmStore, row: RemoteVarModel) -> DomainResult<RemoteVar> {
    let value = if row.is_secret {
        let plaintext = vault_open(
            store.key_ring(),
            &value_context(&row.id),
            &row.value_plain_or_enc,
        )?;
        String::from_utf8(plaintext.to_vec()).map_err(|_| {
            DomainError::Storage("remote variable plaintext is not UTF-8".to_owned())
        })?
    } else {
        row.value_plain_or_enc
    };
    Ok(RemoteVar {
        id: parse_uuid(&row.id, "remote_vars.id")?,
        workspace_id: parse_uuid(&row.workspace_id, "remote_vars.workspace_id")?,
        app_id: parse_uuid(&row.app_id, "remote_vars.app_id")?,
        var_key: row.var_key,
        is_secret: row.is_secret,
        value,
        require_auth: row.require_auth,
        server_only: row.server_only,
        description: row.description,
        created_at_ms: row.created_at_ms,
        updated_at_ms: row.updated_at_ms,
    })
}

fn cloud_function_from_model(row: FunctionModel) -> DomainResult<CloudFunction> {
    Ok(CloudFunction {
        id: parse_uuid(&row.id, "cloud_functions.id")?,
        workspace_id: parse_uuid(&row.workspace_id, "cloud_functions.workspace_id")?,
        app_id: parse_uuid(&row.app_id, "cloud_functions.app_id")?,
        name: row.name,
        description: row.description,
        code_js: row.code_js,
        memory_limit_mb: row.memory_limit_mb,
        timeout_ms: row.timeout_ms,
        enabled: row.enabled,
        version: row.version,
        created_at_ms: row.created_at_ms,
        updated_at_ms: row.updated_at_ms,
    })
}

fn revision_from_model(row: RevisionModel) -> DomainResult<CloudFunctionRevision> {
    Ok(CloudFunctionRevision {
        id: parse_uuid(&row.id, "cloud_function_revisions.id")?,
        workspace_id: parse_uuid(&row.workspace_id, "cloud_function_revisions.workspace_id")?,
        app_id: parse_uuid(&row.app_id, "cloud_function_revisions.app_id")?,
        function_id: parse_uuid(&row.function_id, "cloud_function_revisions.function_id")?,
        version: row.version,
        code_js: row.code_js,
        memory_limit_mb: row.memory_limit_mb,
        timeout_ms: row.timeout_ms,
        created_by_admin_id: row
            .created_by_admin_id
            .as_deref()
            .map(|raw| parse_uuid(raw, "cloud_function_revisions.created_by_admin_id"))
            .transpose()?,
        created_at_ms: row.created_at_ms,
    })
}

fn kv_from_model(row: KvModel) -> DomainResult<CloudKvEntry> {
    Ok(CloudKvEntry {
        workspace_id: parse_uuid(&row.workspace_id, "cloud_kv.workspace_id")?,
        app_id: parse_uuid(&row.app_id, "cloud_kv.app_id")?,
        kv_key: row.kv_key,
        kv_value_json: row.kv_value_json,
        expires_at_ms: row.expires_at_ms,
        updated_at_ms: row.updated_at_ms,
    })
}

#[async_trait]
impl CloudFnRepo for SeaOrmStore {
    async fn upsert_remote_var(&self, input: &UpsertRemoteVar) -> DomainResult<RemoteVar> {
        input.validate()?;
        let timestamp = now_ms();
        let workspace_id = input.workspace_id.to_string();
        let app_id = input.app_id.to_string();
        let txn = self.database().begin().await.map_err(storage_err)?;
        let existing = RemoteVars::find()
            .filter(RemoteVarColumn::WorkspaceId.eq(workspace_id.clone()))
            .filter(RemoteVarColumn::AppId.eq(app_id.clone()))
            .filter(RemoteVarColumn::VarKey.eq(input.var_key.clone()))
            .one(&txn)
            .await
            .map_err(storage_err)?;

        let (id_str, created_at_ms) = match &existing {
            Some(row) => (row.id.clone(), row.created_at_ms),
            None => (Uuid::now_v7().to_string(), timestamp),
        };
        let stored_value = if input.is_secret {
            vault_seal(
                self.key_ring(),
                &value_context(&id_str),
                input.value.as_bytes(),
            )?
        } else {
            input.value.clone()
        };

        if existing.is_some() {
            let updated = RemoteVars::update_many()
                .col_expr(RemoteVarColumn::IsSecret, Expr::value(input.is_secret))
                .col_expr(RemoteVarColumn::ValuePlainOrEnc, Expr::value(stored_value))
                .col_expr(
                    RemoteVarColumn::RequireAuth,
                    Expr::value(input.require_auth),
                )
                .col_expr(RemoteVarColumn::ServerOnly, Expr::value(input.server_only))
                .col_expr(
                    RemoteVarColumn::Description,
                    Expr::value(input.description.clone()),
                )
                .col_expr(RemoteVarColumn::UpdatedAtMs, Expr::value(timestamp))
                .filter(RemoteVarColumn::Id.eq(id_str.clone()))
                .filter(RemoteVarColumn::WorkspaceId.eq(workspace_id))
                .filter(RemoteVarColumn::AppId.eq(app_id))
                .exec(&txn)
                .await
                .map_err(storage_err)?;
            if updated.rows_affected == 0 {
                return Err(DomainError::NotFound {
                    entity: "remote_var",
                });
            }
        } else {
            let active = RemoteVarActive {
                id: Set(id_str.clone()),
                workspace_id: Set(workspace_id),
                app_id: Set(app_id),
                var_key: Set(input.var_key.clone()),
                is_secret: Set(input.is_secret),
                value_plain_or_enc: Set(stored_value),
                require_auth: Set(input.require_auth),
                server_only: Set(input.server_only),
                description: Set(input.description.clone()),
                created_at_ms: Set(created_at_ms),
                updated_at_ms: Set(timestamp),
            };
            RemoteVars::insert(active)
                .exec(&txn)
                .await
                .map_err(|error| map_unique_violation(&error, "remote_var", "var_key"))?;
        }
        txn.commit().await.map_err(storage_err)?;

        Ok(RemoteVar {
            id: parse_uuid(&id_str, "remote_vars.id")?,
            workspace_id: input.workspace_id,
            app_id: input.app_id,
            var_key: input.var_key.clone(),
            is_secret: input.is_secret,
            value: input.value.clone(),
            require_auth: input.require_auth,
            server_only: input.server_only,
            description: input.description.clone(),
            created_at_ms,
            updated_at_ms: timestamp,
        })
    }

    async fn list_remote_vars(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
    ) -> DomainResult<Vec<RemoteVar>> {
        let rows = RemoteVars::find()
            .filter(RemoteVarColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(RemoteVarColumn::AppId.eq(app_id.to_string()))
            .order_by_asc(RemoteVarColumn::VarKey)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter()
            .map(|row| remote_var_from_model(self, row))
            .collect()
    }

    async fn get_remote_var(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        var_key: &str,
    ) -> DomainResult<Option<RemoteVar>> {
        let row = RemoteVars::find()
            .filter(RemoteVarColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(RemoteVarColumn::AppId.eq(app_id.to_string()))
            .filter(RemoteVarColumn::VarKey.eq(var_key.to_owned()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(|row| remote_var_from_model(self, row)).transpose()
    }

    async fn delete_remote_var(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        var_key: &str,
    ) -> DomainResult<bool> {
        let result = RemoteVars::delete_many()
            .filter(RemoteVarColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(RemoteVarColumn::AppId.eq(app_id.to_string()))
            .filter(RemoteVarColumn::VarKey.eq(var_key.to_owned()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        Ok(result.rows_affected > 0)
    }

    async fn create_cloud_function(
        &self,
        input: &CreateCloudFunction,
    ) -> DomainResult<CloudFunction> {
        input.validate()?;
        let timestamp = now_ms();
        let function_id = Uuid::now_v7().to_string();
        let workspace_id = input.workspace_id.to_string();
        let app_id = input.app_id.to_string();
        let txn = self.database().begin().await.map_err(storage_err)?;

        let active = FunctionActive {
            id: Set(function_id.clone()),
            workspace_id: Set(workspace_id.clone()),
            app_id: Set(app_id.clone()),
            name: Set(input.name.clone()),
            description: Set(input.description.clone()),
            code_js: Set(input.code_js.clone()),
            memory_limit_mb: Set(input.memory_limit_mb),
            timeout_ms: Set(input.timeout_ms),
            enabled: Set(input.enabled),
            version: Set(1),
            created_at_ms: Set(timestamp),
            updated_at_ms: Set(timestamp),
        };
        Functions::insert(active)
            .exec(&txn)
            .await
            .map_err(|error| map_unique_violation(&error, "cloud_function", "name"))?;

        let revision = RevisionActive {
            id: Set(Uuid::now_v7().to_string()),
            workspace_id: Set(workspace_id),
            app_id: Set(app_id),
            function_id: Set(function_id.clone()),
            version: Set(1),
            code_js: Set(input.code_js.clone()),
            memory_limit_mb: Set(input.memory_limit_mb),
            timeout_ms: Set(input.timeout_ms),
            created_by_admin_id: Set(input.created_by_admin_id.map(|id| id.to_string())),
            created_at_ms: Set(timestamp),
        };
        Revisions::insert(revision)
            .exec(&txn)
            .await
            .map_err(storage_err)?;
        txn.commit().await.map_err(storage_err)?;

        Ok(CloudFunction {
            id: parse_uuid(&function_id, "cloud_functions.id")?,
            workspace_id: input.workspace_id,
            app_id: input.app_id,
            name: input.name.clone(),
            description: input.description.clone(),
            code_js: input.code_js.clone(),
            memory_limit_mb: input.memory_limit_mb,
            timeout_ms: input.timeout_ms,
            enabled: input.enabled,
            version: 1,
            created_at_ms: timestamp,
            updated_at_ms: timestamp,
        })
    }

    async fn get_cloud_function(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        function_id: Uuid,
    ) -> DomainResult<Option<CloudFunction>> {
        let row = Functions::find_by_id(function_id.to_string())
            .filter(FunctionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(FunctionColumn::AppId.eq(app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(cloud_function_from_model).transpose()
    }

    async fn find_cloud_function_by_name(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        name: &str,
    ) -> DomainResult<Option<CloudFunction>> {
        let row = Functions::find()
            .filter(FunctionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(FunctionColumn::AppId.eq(app_id.to_string()))
            .filter(FunctionColumn::Name.eq(name.to_owned()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(cloud_function_from_model).transpose()
    }

    async fn list_cloud_functions(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
    ) -> DomainResult<Vec<CloudFunction>> {
        let rows = Functions::find()
            .filter(FunctionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(FunctionColumn::AppId.eq(app_id.to_string()))
            .order_by_asc(FunctionColumn::Name)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(cloud_function_from_model).collect()
    }

    #[allow(clippy::too_many_lines)]
    async fn update_cloud_function(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        function_id: Uuid,
        update: &UpdateCloudFunction,
    ) -> DomainResult<CloudFunction> {
        if let Some(code) = &update.code_js {
            lizen_domain::validate_cloud_function_code(code)?;
        }
        if let Some(memory) = update.memory_limit_mb {
            if !(CLOUD_FUNCTION_MEMORY_MIN_MB..=CLOUD_FUNCTION_MEMORY_MAX_MB).contains(&memory) {
                return Err(DomainError::InvalidInput(
                    "memory_limit_mb must be within 1..=32".to_owned(),
                ));
            }
        }
        if let Some(timeout) = update.timeout_ms {
            if !(CLOUD_FUNCTION_TIMEOUT_MIN_MS..=CLOUD_FUNCTION_TIMEOUT_MAX_MS).contains(&timeout) {
                return Err(DomainError::InvalidInput(
                    "timeout_ms must be within 10..=2000".to_owned(),
                ));
            }
        }
        if let Some(description) = &update.description {
            if description.chars().count() > 256 {
                return Err(DomainError::InvalidInput(
                    "description must be at most 256 characters".to_owned(),
                ));
            }
        }

        let txn = self.database().begin().await.map_err(storage_err)?;
        let existing = Functions::find_by_id(function_id.to_string())
            .filter(FunctionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(FunctionColumn::AppId.eq(app_id.to_string()))
            .one(&txn)
            .await
            .map_err(storage_err)?
            .ok_or(DomainError::NotFound {
                entity: "cloud_function",
            })?;

        let new_code = update
            .code_js
            .clone()
            .unwrap_or_else(|| existing.code_js.clone());
        let new_memory = update.memory_limit_mb.unwrap_or(existing.memory_limit_mb);
        let new_timeout = update.timeout_ms.unwrap_or(existing.timeout_ms);
        lizen_domain::validate_cloud_function_limits(new_memory, new_timeout)?;
        let content_changed = new_code != existing.code_js
            || new_memory != existing.memory_limit_mb
            || new_timeout != existing.timeout_ms;
        let new_version = if content_changed {
            existing.version.saturating_add(1)
        } else {
            existing.version
        };
        let new_description = update
            .description
            .clone()
            .or_else(|| existing.description.clone());
        let new_enabled = update.enabled.unwrap_or(existing.enabled);
        let timestamp = now_ms();

        let updated = Functions::update_many()
            .col_expr(FunctionColumn::CodeJs, Expr::value(new_code.clone()))
            .col_expr(
                FunctionColumn::Description,
                Expr::value(new_description.clone()),
            )
            .col_expr(FunctionColumn::MemoryLimitMb, Expr::value(new_memory))
            .col_expr(FunctionColumn::TimeoutMs, Expr::value(new_timeout))
            .col_expr(FunctionColumn::Enabled, Expr::value(new_enabled))
            .col_expr(FunctionColumn::Version, Expr::value(new_version))
            .col_expr(FunctionColumn::UpdatedAtMs, Expr::value(timestamp))
            .filter(FunctionColumn::Id.eq(function_id.to_string()))
            .filter(FunctionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(FunctionColumn::AppId.eq(app_id.to_string()))
            .filter(FunctionColumn::Version.eq(existing.version))
            .exec(&txn)
            .await
            .map_err(storage_err)?;
        if updated.rows_affected != 1 {
            return Err(DomainError::ConcurrentModification {
                entity: "cloud_function",
            });
        }

        if content_changed {
            let revision = RevisionActive {
                id: Set(Uuid::now_v7().to_string()),
                workspace_id: Set(workspace_id.to_string()),
                app_id: Set(app_id.to_string()),
                function_id: Set(function_id.to_string()),
                version: Set(new_version),
                code_js: Set(new_code.clone()),
                memory_limit_mb: Set(new_memory),
                timeout_ms: Set(new_timeout),
                created_by_admin_id: Set(update.updated_by_admin_id.map(|id| id.to_string())),
                created_at_ms: Set(timestamp),
            };
            Revisions::insert(revision)
                .exec(&txn)
                .await
                .map_err(|error| {
                    map_unique_violation(&error, "cloud_function_revision", "version")
                })?;
        }
        txn.commit().await.map_err(storage_err)?;

        Ok(CloudFunction {
            id: function_id,
            workspace_id,
            app_id,
            name: existing.name,
            description: new_description,
            code_js: new_code,
            memory_limit_mb: new_memory,
            timeout_ms: new_timeout,
            enabled: new_enabled,
            version: new_version,
            created_at_ms: existing.created_at_ms,
            updated_at_ms: timestamp,
        })
    }

    async fn delete_cloud_function(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        function_id: Uuid,
    ) -> DomainResult<bool> {
        let result = Functions::delete_many()
            .filter(FunctionColumn::Id.eq(function_id.to_string()))
            .filter(FunctionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(FunctionColumn::AppId.eq(app_id.to_string()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        Ok(result.rows_affected > 0)
    }

    async fn list_cloud_function_revisions(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        function_id: Uuid,
    ) -> DomainResult<Vec<CloudFunctionRevision>> {
        let exists = Functions::find_by_id(function_id.to_string())
            .filter(FunctionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(FunctionColumn::AppId.eq(app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        if exists.is_none() {
            return Err(DomainError::NotFound {
                entity: "cloud_function",
            });
        }
        let rows = Revisions::find()
            .filter(RevisionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(RevisionColumn::AppId.eq(app_id.to_string()))
            .filter(RevisionColumn::FunctionId.eq(function_id.to_string()))
            .order_by_desc(RevisionColumn::Version)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(revision_from_model).collect()
    }

    #[allow(clippy::too_many_lines)]
    async fn rollback_cloud_function(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        function_id: Uuid,
        version: i32,
        admin_id: Option<Uuid>,
    ) -> DomainResult<CloudFunction> {
        let txn = self.database().begin().await.map_err(storage_err)?;
        let existing = Functions::find_by_id(function_id.to_string())
            .filter(FunctionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(FunctionColumn::AppId.eq(app_id.to_string()))
            .one(&txn)
            .await
            .map_err(storage_err)?
            .ok_or(DomainError::NotFound {
                entity: "cloud_function",
            })?;
        let target = Revisions::find()
            .filter(RevisionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(RevisionColumn::AppId.eq(app_id.to_string()))
            .filter(RevisionColumn::FunctionId.eq(function_id.to_string()))
            .filter(RevisionColumn::Version.eq(version))
            .one(&txn)
            .await
            .map_err(storage_err)?
            .ok_or(DomainError::NotFound {
                entity: "cloud_function_revision",
            })?;

        let timestamp = now_ms();
        let new_version = existing.version.saturating_add(1);
        let updated = Functions::update_many()
            .col_expr(FunctionColumn::CodeJs, Expr::value(target.code_js.clone()))
            .col_expr(
                FunctionColumn::MemoryLimitMb,
                Expr::value(target.memory_limit_mb),
            )
            .col_expr(FunctionColumn::TimeoutMs, Expr::value(target.timeout_ms))
            .col_expr(FunctionColumn::Version, Expr::value(new_version))
            .col_expr(FunctionColumn::UpdatedAtMs, Expr::value(timestamp))
            .filter(FunctionColumn::Id.eq(function_id.to_string()))
            .filter(FunctionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(FunctionColumn::AppId.eq(app_id.to_string()))
            .filter(FunctionColumn::Version.eq(existing.version))
            .exec(&txn)
            .await
            .map_err(storage_err)?;
        if updated.rows_affected != 1 {
            return Err(DomainError::ConcurrentModification {
                entity: "cloud_function",
            });
        }

        let revision = RevisionActive {
            id: Set(Uuid::now_v7().to_string()),
            workspace_id: Set(workspace_id.to_string()),
            app_id: Set(app_id.to_string()),
            function_id: Set(function_id.to_string()),
            version: Set(new_version),
            code_js: Set(target.code_js.clone()),
            memory_limit_mb: Set(target.memory_limit_mb),
            timeout_ms: Set(target.timeout_ms),
            created_by_admin_id: Set(admin_id.map(|id| id.to_string())),
            created_at_ms: Set(timestamp),
        };
        Revisions::insert(revision)
            .exec(&txn)
            .await
            .map_err(|error| map_unique_violation(&error, "cloud_function_revision", "version"))?;
        txn.commit().await.map_err(storage_err)?;

        Ok(CloudFunction {
            id: function_id,
            workspace_id,
            app_id,
            name: existing.name,
            description: existing.description,
            code_js: target.code_js,
            memory_limit_mb: target.memory_limit_mb,
            timeout_ms: target.timeout_ms,
            enabled: existing.enabled,
            version: new_version,
            created_at_ms: existing.created_at_ms,
            updated_at_ms: timestamp,
        })
    }

    async fn get_cloud_kv(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        kv_key: &str,
        now_ms: i64,
    ) -> DomainResult<Option<CloudKvEntry>> {
        let row = CloudKv::find()
            .filter(KvColumn::AppId.eq(app_id.to_string()))
            .filter(KvColumn::KvKey.eq(kv_key.to_owned()))
            .filter(KvColumn::WorkspaceId.eq(workspace_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        match row {
            Some(row) if row.expires_at_ms.is_some_and(|expires| expires <= now_ms) => Ok(None),
            Some(row) => kv_from_model(row).map(Some),
            None => Ok(None),
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn set_cloud_kv(
        &self,
        entry: &CloudKvEntry,
        max_keys: u64,
        now_ms: i64,
    ) -> DomainResult<CloudKvEntry> {
        if !valid_cloud_kv_key(&entry.kv_key) {
            return Err(DomainError::InvalidInput(
                "kv_key must be 1..=128 characters without control characters".to_owned(),
            ));
        }
        if entry.kv_value_json.len() > CLOUD_KV_MAX_VALUE_BYTES {
            return Err(DomainError::InvalidInput(format!(
                "kv value must be at most {CLOUD_KV_MAX_VALUE_BYTES} bytes"
            )));
        }
        let workspace_id = entry.workspace_id.to_string();
        let app_id = entry.app_id.to_string();
        let txn = self.database().begin().await.map_err(storage_err)?;

        // Lock the parent application row on PostgreSQL/MySQL so concurrent
        // KV quota checks for the same app serialize instead of both reading a
        // stale count under READ COMMITTED. SQLite ignores FOR UPDATE; its
        // single-writer transaction provides the equivalent serialization.
        let mut select = Applications::find_by_id(app_id.clone())
            .filter(ApplicationColumn::WorkspaceId.eq(workspace_id.clone()));
        if txn.get_database_backend() != DbBackend::Sqlite {
            select = select.lock_exclusive();
        }
        let application = select.one(&txn).await.map_err(storage_err)?;
        if application.is_none() {
            return Err(DomainError::NotFound {
                entity: "application",
            });
        }

        // Purge expired entries of this application first so they never count
        // toward the quota.
        CloudKv::delete_many()
            .filter(KvColumn::WorkspaceId.eq(workspace_id.clone()))
            .filter(KvColumn::AppId.eq(app_id.clone()))
            .filter(KvColumn::ExpiresAtMs.lte(now_ms))
            .exec(&txn)
            .await
            .map_err(storage_err)?;

        let existing = CloudKv::find()
            .filter(KvColumn::WorkspaceId.eq(workspace_id.clone()))
            .filter(KvColumn::AppId.eq(app_id.clone()))
            .filter(KvColumn::KvKey.eq(entry.kv_key.clone()))
            .one(&txn)
            .await
            .map_err(storage_err)?;

        if existing.is_some() {
            CloudKv::update_many()
                .col_expr(
                    KvColumn::KvValueJson,
                    Expr::value(entry.kv_value_json.clone()),
                )
                .col_expr(KvColumn::ExpiresAtMs, Expr::value(entry.expires_at_ms))
                .col_expr(KvColumn::UpdatedAtMs, Expr::value(entry.updated_at_ms))
                .filter(KvColumn::WorkspaceId.eq(workspace_id))
                .filter(KvColumn::AppId.eq(app_id))
                .filter(KvColumn::KvKey.eq(entry.kv_key.clone()))
                .exec(&txn)
                .await
                .map_err(storage_err)?;
        } else {
            let active_count = CloudKv::find()
                .filter(KvColumn::WorkspaceId.eq(workspace_id.clone()))
                .filter(KvColumn::AppId.eq(app_id.clone()))
                .count(&txn)
                .await
                .map_err(storage_err)?;
            if active_count >= max_keys {
                return Err(DomainError::CloudKvQuotaExceeded { max_keys });
            }
            let active = KvActive {
                app_id: Set(app_id),
                kv_key: Set(entry.kv_key.clone()),
                workspace_id: Set(workspace_id),
                kv_value_json: Set(entry.kv_value_json.clone()),
                expires_at_ms: Set(entry.expires_at_ms),
                updated_at_ms: Set(entry.updated_at_ms),
            };
            CloudKv::insert(active)
                .exec(&txn)
                .await
                .map_err(|error| map_unique_violation(&error, "cloud_kv", "kv_key"))?;
        }
        txn.commit().await.map_err(storage_err)?;
        Ok(entry.clone())
    }

    async fn delete_cloud_kv(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        kv_key: &str,
    ) -> DomainResult<bool> {
        let result = CloudKv::delete_many()
            .filter(KvColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(KvColumn::AppId.eq(app_id.to_string()))
            .filter(KvColumn::KvKey.eq(kv_key.to_owned()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        Ok(result.rows_affected > 0)
    }

    async fn list_cloud_kv(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        now_ms: i64,
        limit: u64,
        offset: u64,
    ) -> DomainResult<Vec<CloudKvEntry>> {
        let rows = CloudKv::find()
            .filter(KvColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(KvColumn::AppId.eq(app_id.to_string()))
            .filter(
                Condition::any()
                    .add(KvColumn::ExpiresAtMs.is_null())
                    .add(KvColumn::ExpiresAtMs.gt(now_ms)),
            )
            .order_by_asc(KvColumn::KvKey)
            .limit(limit)
            .offset(offset)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(kv_from_model).collect()
    }

    async fn count_active_cloud_kv(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        now_ms: i64,
    ) -> DomainResult<u64> {
        let count = CloudKv::find()
            .filter(KvColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(KvColumn::AppId.eq(app_id.to_string()))
            .filter(
                Condition::any()
                    .add(KvColumn::ExpiresAtMs.is_null())
                    .add(KvColumn::ExpiresAtMs.gt(now_ms)),
            )
            .count(self.database())
            .await
            .map_err(storage_err)?;
        Ok(count)
    }
}
