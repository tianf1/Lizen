//! `SecurityRepo` implementation: blacklist entries and append-only audit logs.

use async_trait::async_trait;
use lizen_domain::{
    now_ms, AuditLog, AuditLogQuery, BlacklistEntry, BlacklistTargetType, DomainError,
    DomainResult, NewBlacklistEntry, SecurityRepo,
};
use sea_orm::{
    ActiveValue::Set, ColumnTrait, Condition, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
};
use uuid::Uuid;

use crate::entities::applications::{Column as ApplicationColumn, Entity as Applications};
use crate::entities::audit_logs::{
    ActiveModel as AuditActiveModel, Column as AuditColumn, Entity as AuditLogs,
};
use crate::entities::blacklist_entries::{
    ActiveModel as BlacklistActiveModel, Column as BlacklistColumn, Entity as BlacklistEntries,
};

use super::convert::{audit_log_from_model, blacklist_from_model};
use super::{map_unique_violation, storage_err, SeaOrmStore};

async fn ensure_application_in_workspace(
    store: &SeaOrmStore,
    workspace_id: Uuid,
    app_id: Uuid,
) -> DomainResult<()> {
    let application = Applications::find_by_id(app_id.to_string())
        .filter(ApplicationColumn::WorkspaceId.eq(workspace_id.to_string()))
        .one(store.database())
        .await
        .map_err(storage_err)?;
    if application.is_none() {
        return Err(DomainError::NotFound {
            entity: "application",
        });
    }
    Ok(())
}

#[async_trait]
impl SecurityRepo for SeaOrmStore {
    async fn add_blacklist_entry(&self, new: &NewBlacklistEntry) -> DomainResult<BlacklistEntry> {
        if new.target_value.trim().is_empty() {
            return Err(DomainError::InvalidInput(
                "blacklist target_value must not be empty".to_owned(),
            ));
        }
        if let Some(app_id) = new.app_id {
            ensure_application_in_workspace(self, new.workspace_id, app_id).await?;
        }
        let entry = BlacklistEntry {
            id: Uuid::now_v7(),
            workspace_id: new.workspace_id,
            app_id: new.app_id,
            target_type: new.target_type,
            target_value: new.target_value.clone(),
            reason: new.reason.clone(),
            expires_at_ms: new.expires_at_ms,
            created_at_ms: now_ms(),
        };
        let active = BlacklistActiveModel {
            id: Set(entry.id.to_string()),
            workspace_id: Set(entry.workspace_id.to_string()),
            app_id: Set(entry.app_id.map(|id| id.to_string())),
            target_type: Set(entry.target_type.as_str().to_owned()),
            target_value: Set(entry.target_value.clone()),
            reason: Set(entry.reason.clone()),
            expires_at_ms: Set(entry.expires_at_ms),
            created_at_ms: Set(entry.created_at_ms),
        };
        BlacklistEntries::insert(active)
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        Ok(entry)
    }

    async fn remove_blacklist_entry(
        &self,
        workspace_id: Uuid,
        entry_id: Uuid,
    ) -> DomainResult<bool> {
        let result = BlacklistEntries::delete_many()
            .filter(BlacklistColumn::Id.eq(entry_id.to_string()))
            .filter(BlacklistColumn::WorkspaceId.eq(workspace_id.to_string()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        Ok(result.rows_affected > 0)
    }

    async fn find_blacklist_match(
        &self,
        workspace_id: Uuid,
        app_id: Option<Uuid>,
        target_type: BlacklistTargetType,
        target_value: &str,
        now_ms: i64,
    ) -> DomainResult<Option<BlacklistEntry>> {
        let scope = match app_id {
            Some(app_id) => Condition::any()
                .add(BlacklistColumn::AppId.eq(app_id.to_string()))
                .add(BlacklistColumn::AppId.is_null()),
            None => Condition::all().add(BlacklistColumn::AppId.is_null()),
        };
        let not_expired = Condition::any()
            .add(BlacklistColumn::ExpiresAtMs.is_null())
            .add(BlacklistColumn::ExpiresAtMs.gt(now_ms));

        let row = BlacklistEntries::find()
            .filter(BlacklistColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(BlacklistColumn::TargetType.eq(target_type.as_str()))
            .filter(BlacklistColumn::TargetValue.eq(target_value))
            .filter(scope)
            .filter(not_expired)
            .order_by_asc(BlacklistColumn::CreatedAtMs)
            .order_by_asc(BlacklistColumn::Id)
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(blacklist_from_model).transpose()
    }

    async fn list_blacklist_entries(
        &self,
        workspace_id: Uuid,
        app_id: Option<Uuid>,
        include_global: bool,
    ) -> DomainResult<Vec<BlacklistEntry>> {
        let mut select = BlacklistEntries::find()
            .filter(BlacklistColumn::WorkspaceId.eq(workspace_id.to_string()));
        select = match (app_id, include_global) {
            (Some(app_id), true) => select.filter(
                Condition::any()
                    .add(BlacklistColumn::AppId.eq(app_id.to_string()))
                    .add(BlacklistColumn::AppId.is_null()),
            ),
            (Some(app_id), false) => select.filter(BlacklistColumn::AppId.eq(app_id.to_string())),
            (None, true) => select,
            (None, false) => select.filter(BlacklistColumn::AppId.is_null()),
        };
        let rows = select
            .order_by_desc(BlacklistColumn::CreatedAtMs)
            .order_by_desc(BlacklistColumn::Id)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(blacklist_from_model).collect()
    }

    async fn append_audit_log(&self, entry: &AuditLog) -> DomainResult<AuditLog> {
        if let Some(app_id) = entry.app_id {
            ensure_application_in_workspace(self, entry.workspace_id, app_id).await?;
        }
        let active = AuditActiveModel {
            id: Set(entry.id.to_string()),
            workspace_id: Set(entry.workspace_id.to_string()),
            app_id: Set(entry.app_id.map(|id| id.to_string())),
            actor_type: Set(entry.actor_type.as_str().to_owned()),
            actor_id: Set(entry.actor_id.clone()),
            event_type: Set(entry.event_type.clone()),
            ip: Set(entry.ip.clone()),
            region: Set(entry.region.clone()),
            detail_json: Set(entry.detail_json.clone()),
            created_at_ms: Set(entry.created_at_ms),
        };
        AuditLogs::insert(active)
            .exec(self.database())
            .await
            .map_err(|e| map_unique_violation(&e, "audit_log", "id"))?;
        Ok(entry.clone())
    }

    async fn list_audit_logs(
        &self,
        workspace_id: Uuid,
        query: &AuditLogQuery,
    ) -> DomainResult<Vec<AuditLog>> {
        let mut select =
            AuditLogs::find().filter(AuditColumn::WorkspaceId.eq(workspace_id.to_string()));
        if let Some(app_id) = query.app_id {
            select = select.filter(AuditColumn::AppId.eq(app_id.to_string()));
        }
        let rows = select
            .order_by_desc(AuditColumn::CreatedAtMs)
            .order_by_desc(AuditColumn::Id)
            .limit(query.limit)
            .offset(query.offset)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(audit_log_from_model).collect()
    }
}
