//! `WorkspaceRepo` implementation.

use async_trait::async_trait;
use lizen_domain::{DomainResult, Workspace, WorkspaceRepo};
use sea_orm::{ActiveValue::Set, ColumnTrait, EntityTrait, QueryFilter};
use uuid::Uuid;

use crate::entities::workspaces::{ActiveModel, Column, Entity};

use super::convert::workspace_from_model;
use super::{map_unique_violation, storage_err, SeaOrmStore};

#[async_trait]
impl WorkspaceRepo for SeaOrmStore {
    async fn create_workspace(&self, workspace: &Workspace) -> DomainResult<Workspace> {
        let active = ActiveModel {
            id: Set(workspace.id.to_string()),
            slug: Set(workspace.slug.clone()),
            name: Set(workspace.name.clone()),
            plan_tier: Set(workspace.plan_tier.as_str().to_owned()),
            quota_json: Set(workspace.quota_json.clone()),
            status: Set(workspace.status.as_str().to_owned()),
            created_at_ms: Set(workspace.created_at_ms),
        };
        Entity::insert(active)
            .exec(self.database())
            .await
            .map_err(|e| map_unique_violation(&e, "workspace", "slug"))?;
        Ok(workspace.clone())
    }

    async fn get_workspace(&self, workspace_id: Uuid) -> DomainResult<Option<Workspace>> {
        let row = Entity::find_by_id(workspace_id.to_string())
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(workspace_from_model).transpose()
    }

    async fn get_workspace_by_slug(&self, slug: &str) -> DomainResult<Option<Workspace>> {
        let row = Entity::find()
            .filter(Column::Slug.eq(slug))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(workspace_from_model).transpose()
    }
}
