//! Workspace-level aggregate counters for the admin dashboard overview.

use lizen_domain::{now_ms, DomainResult};
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait as _, QueryFilter};
use uuid::Uuid;

use crate::entities::active_sessions::{Column as SessionColumn, Entity as ActiveSessions};
use crate::entities::applications::{Column as ApplicationColumn, Entity as Applications};
use crate::entities::license_keys::{Column as KeyColumn, Entity as LicenseKeys};
use crate::entities::subjects::{Column as SubjectColumn, Entity as Subjects};

use super::{storage_err, SeaOrmStore};

/// Aggregate counters returned by [`SeaOrmStore::workspace_overview_counts`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WorkspaceOverviewCounts {
    /// Total applications in the workspace.
    pub total_apps: u64,
    /// Active applications in the workspace.
    pub active_apps: u64,
    /// Total subjects across all applications in the workspace.
    pub total_subjects: u64,
    /// License keys currently in `unused` state.
    pub unused_keys: u64,
    /// License keys currently in `redeemed` state.
    pub redeemed_keys: u64,
    /// Non-expired online sessions across all applications in the workspace.
    pub online_sessions: u64,
}

impl SeaOrmStore {
    /// Returns SQL `COUNT(*)` aggregates scoped to `workspace_id` without
    /// materializing any table rows.
    pub async fn workspace_overview_counts(
        &self,
        workspace_id: Uuid,
    ) -> DomainResult<WorkspaceOverviewCounts> {
        let workspace = workspace_id.to_string();
        let db = self.database();

        let total_apps = Applications::find()
            .filter(ApplicationColumn::WorkspaceId.eq(workspace.clone()))
            .count(db)
            .await
            .map_err(storage_err)?;
        let active_apps = Applications::find()
            .filter(ApplicationColumn::WorkspaceId.eq(workspace.clone()))
            .filter(ApplicationColumn::Status.eq("active"))
            .count(db)
            .await
            .map_err(storage_err)?;
        let total_subjects = Subjects::find()
            .filter(SubjectColumn::WorkspaceId.eq(workspace.clone()))
            .count(db)
            .await
            .map_err(storage_err)?;
        let unused_keys = LicenseKeys::find()
            .filter(KeyColumn::WorkspaceId.eq(workspace.clone()))
            .filter(KeyColumn::Status.eq("unused"))
            .count(db)
            .await
            .map_err(storage_err)?;
        let redeemed_keys = LicenseKeys::find()
            .filter(KeyColumn::WorkspaceId.eq(workspace.clone()))
            .filter(KeyColumn::Status.eq("redeemed"))
            .count(db)
            .await
            .map_err(storage_err)?;
        let online_sessions = ActiveSessions::find()
            .filter(SessionColumn::WorkspaceId.eq(workspace))
            .filter(SessionColumn::State.eq("online"))
            .filter(SessionColumn::ExpiresAtMs.gt(now_ms()))
            .count(db)
            .await
            .map_err(storage_err)?;

        Ok(WorkspaceOverviewCounts {
            total_apps,
            active_apps,
            total_subjects,
            unused_keys,
            redeemed_keys,
            online_sessions,
        })
    }
}
