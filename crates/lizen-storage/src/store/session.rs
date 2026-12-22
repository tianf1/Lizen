//! `SessionRepo` implementation: device bindings, atomic session token
//! rotation, and forced-offline state transitions.

use async_trait::async_trait;
use lizen_domain::{
    now_ms, ActiveSession, DeviceBinding, DeviceStatus, DomainError, DomainResult,
    NewActiveSession, NewDeviceBinding, SessionRepo, SessionState, SessionTokenRotation,
};
use lizen_proto::ct_eq_str;
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveValue::Set, ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QueryOrder,
    TransactionTrait,
};
use uuid::Uuid;

use crate::entities::active_sessions::{
    ActiveModel as SessionActiveModel, Column as SessionColumn, Entity as Sessions,
};
use crate::entities::device_bindings::{
    ActiveModel as DeviceActiveModel, Column as DeviceColumn, Entity as Devices,
};
use crate::entities::entitlements::{Column as EntitlementColumn, Entity as Entitlements};

use super::convert::{active_session_from_model, device_binding_from_model};
use super::{storage_err, SeaOrmStore};

/// Allowed session state transitions. A kicked or expired session can never be
/// resurrected back to `online` through this repository.
fn session_state_transition_allowed(from: SessionState, to: SessionState) -> bool {
    if from == to {
        return true;
    }
    matches!(
        (from, to),
        (
            SessionState::Online,
            SessionState::Kicked | SessionState::Expired
        )
    )
}

#[async_trait]
impl SessionRepo for SeaOrmStore {
    async fn create_device_binding(&self, new: &NewDeviceBinding) -> DomainResult<DeviceBinding> {
        let entitlement = Entitlements::find_by_id(new.entitlement_id.to_string())
            .filter(EntitlementColumn::WorkspaceId.eq(new.workspace_id.to_string()))
            .filter(EntitlementColumn::AppId.eq(new.app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        if entitlement.is_none() {
            return Err(DomainError::NotFound {
                entity: "entitlement",
            });
        }
        let timestamp = now_ms();
        let factor_hashes_json = serde_json::to_string(&new.factor_hashes).map_err(storage_err)?;
        let binding = DeviceBinding {
            id: Uuid::now_v7(),
            workspace_id: new.workspace_id,
            app_id: new.app_id,
            entitlement_id: new.entitlement_id,
            factor_hashes: new.factor_hashes.clone(),
            device_label: new.device_label.clone(),
            status: DeviceStatus::Active,
            first_seen_at_ms: timestamp,
            last_seen_at_ms: timestamp,
            last_ip: new.last_ip.clone(),
        };
        let active = DeviceActiveModel {
            id: Set(binding.id.to_string()),
            workspace_id: Set(binding.workspace_id.to_string()),
            app_id: Set(binding.app_id.to_string()),
            entitlement_id: Set(binding.entitlement_id.to_string()),
            factor_hashes_json: Set(factor_hashes_json),
            device_label: Set(binding.device_label.clone()),
            status: Set(binding.status.as_str().to_owned()),
            first_seen_at_ms: Set(binding.first_seen_at_ms),
            last_seen_at_ms: Set(binding.last_seen_at_ms),
            last_ip: Set(binding.last_ip.clone()),
        };
        Devices::insert(active)
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        Ok(binding)
    }

    async fn list_active_devices(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
    ) -> DomainResult<Vec<DeviceBinding>> {
        let rows = Devices::find()
            .filter(DeviceColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(DeviceColumn::AppId.eq(app_id.to_string()))
            .filter(DeviceColumn::EntitlementId.eq(entitlement_id.to_string()))
            .filter(DeviceColumn::Status.eq(DeviceStatus::Active.as_str()))
            .order_by_asc(DeviceColumn::FirstSeenAtMs)
            .order_by_asc(DeviceColumn::Id)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(device_binding_from_model).collect()
    }

    async fn update_device_status(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        device_id: Uuid,
        status: DeviceStatus,
    ) -> DomainResult<DeviceBinding> {
        let current = Devices::find_by_id(device_id.to_string())
            .filter(DeviceColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(DeviceColumn::AppId.eq(app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?
            .ok_or(DomainError::NotFound {
                entity: "device_binding",
            })?;
        let mut binding = device_binding_from_model(current)?;
        let updated_at = now_ms();
        let updated = Devices::update_many()
            .col_expr(
                DeviceColumn::Status,
                Expr::value(status.as_str().to_owned()),
            )
            .col_expr(DeviceColumn::LastSeenAtMs, Expr::value(updated_at))
            .filter(DeviceColumn::Id.eq(device_id.to_string()))
            .filter(DeviceColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(DeviceColumn::AppId.eq(app_id.to_string()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        if updated.rows_affected != 1 {
            return Err(DomainError::NotFound {
                entity: "device_binding",
            });
        }
        binding.status = status;
        binding.last_seen_at_ms = updated_at;
        Ok(binding)
    }

    async fn increment_unbind_count(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
    ) -> DomainResult<i32> {
        let result = Entitlements::update_many()
            .col_expr(
                EntitlementColumn::UnbindUsedCount,
                Expr::col(EntitlementColumn::UnbindUsedCount).add(1),
            )
            .col_expr(EntitlementColumn::UpdatedAtMs, Expr::value(now_ms()))
            .filter(EntitlementColumn::Id.eq(entitlement_id.to_string()))
            .filter(EntitlementColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(EntitlementColumn::AppId.eq(app_id.to_string()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        if result.rows_affected != 1 {
            return Err(DomainError::NotFound {
                entity: "entitlement",
            });
        }
        let row = Entitlements::find_by_id(entitlement_id.to_string())
            .filter(EntitlementColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(EntitlementColumn::AppId.eq(app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?
            .ok_or(DomainError::NotFound {
                entity: "entitlement",
            })?;
        Ok(row.unbind_used_count)
    }

    async fn create_active_session(&self, new: &NewActiveSession) -> DomainResult<ActiveSession> {
        if new.token_hash.is_empty() {
            return Err(DomainError::InvalidInput(
                "token_hash must not be empty".to_owned(),
            ));
        }
        let timestamp = now_ms();
        if new.expires_at_ms <= timestamp {
            return Err(DomainError::InvalidInput(
                "session expires_at_ms must be in the future".to_owned(),
            ));
        }
        let entitlement = Entitlements::find_by_id(new.entitlement_id.to_string())
            .filter(EntitlementColumn::WorkspaceId.eq(new.workspace_id.to_string()))
            .filter(EntitlementColumn::AppId.eq(new.app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        if entitlement.is_none() {
            return Err(DomainError::NotFound {
                entity: "entitlement",
            });
        }
        let device = Devices::find_by_id(new.device_id.to_string())
            .filter(DeviceColumn::WorkspaceId.eq(new.workspace_id.to_string()))
            .filter(DeviceColumn::AppId.eq(new.app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?
            .ok_or(DomainError::NotFound {
                entity: "device_binding",
            })?;
        if device.entitlement_id != new.entitlement_id.to_string() {
            return Err(DomainError::InvalidInput(
                "device binding does not belong to entitlement".to_owned(),
            ));
        }
        let session = ActiveSession {
            id: Uuid::now_v7(),
            workspace_id: new.workspace_id,
            app_id: new.app_id,
            entitlement_id: new.entitlement_id,
            device_id: new.device_id,
            transport: new.transport,
            token_hash: new.token_hash.clone(),
            rotation_seq: 0,
            client_ip: new.client_ip.clone(),
            client_version: new.client_version.clone(),
            region_code: new.region_code.clone(),
            state: SessionState::Online,
            last_heartbeat_at_ms: timestamp,
            expires_at_ms: new.expires_at_ms,
        };
        let active = SessionActiveModel {
            id: Set(session.id.to_string()),
            workspace_id: Set(session.workspace_id.to_string()),
            app_id: Set(session.app_id.to_string()),
            entitlement_id: Set(session.entitlement_id.to_string()),
            device_id: Set(session.device_id.to_string()),
            transport: Set(lizen_domain::transport_mode_to_db(session.transport).to_owned()),
            token_hash: Set(session.token_hash.clone()),
            rotation_seq: Set(session.rotation_seq),
            client_ip: Set(session.client_ip.clone()),
            client_version: Set(session.client_version.clone()),
            region_code: Set(session.region_code.clone()),
            state: Set(session.state.as_str().to_owned()),
            last_heartbeat_at_ms: Set(session.last_heartbeat_at_ms),
            expires_at_ms: Set(session.expires_at_ms),
        };
        Sessions::insert(active)
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        Ok(session)
    }

    async fn get_active_session(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        session_id: Uuid,
    ) -> DomainResult<Option<ActiveSession>> {
        let row = Sessions::find_by_id(session_id.to_string())
            .filter(SessionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(SessionColumn::AppId.eq(app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(active_session_from_model).transpose()
    }

    async fn rotate_session_token(
        &self,
        rotation: &SessionTokenRotation,
    ) -> DomainResult<ActiveSession> {
        let workspace_id = rotation.workspace_id;
        let app_id = rotation.app_id;
        let session_id = rotation.session_id;
        let expected_rotation_seq = rotation.expected_rotation_seq;
        if rotation.new_token_hash.is_empty() {
            return Err(DomainError::InvalidInput(
                "new token_hash must not be empty".to_owned(),
            ));
        }
        if ct_eq_str(&rotation.new_token_hash, &rotation.expected_token_hash) {
            return Err(DomainError::InvalidInput(
                "rotated token hash must differ from the previous hash".to_owned(),
            ));
        }
        if rotation.new_expires_at_ms <= rotation.now_ms {
            return Err(DomainError::InvalidInput(
                "new session expiry must be after rotation time".to_owned(),
            ));
        }
        let next_seq = expected_rotation_seq
            .checked_add(1)
            .ok_or_else(|| DomainError::InvalidInput("rotation_seq overflow".to_owned()))?;

        // Single conditional UPDATE: the old token hash, the old rotation
        // sequence, and the online state must all still hold, otherwise no row
        // is touched and the rotation is rejected.
        let result = Sessions::update_many()
            .col_expr(
                SessionColumn::TokenHash,
                Expr::value(rotation.new_token_hash.clone()),
            )
            .col_expr(SessionColumn::RotationSeq, Expr::value(next_seq))
            .col_expr(
                SessionColumn::LastHeartbeatAtMs,
                Expr::value(rotation.now_ms),
            )
            .col_expr(
                SessionColumn::ExpiresAtMs,
                Expr::value(rotation.new_expires_at_ms),
            )
            .filter(SessionColumn::Id.eq(session_id.to_string()))
            .filter(SessionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(SessionColumn::AppId.eq(app_id.to_string()))
            .filter(SessionColumn::TokenHash.eq(rotation.expected_token_hash.clone()))
            .filter(SessionColumn::RotationSeq.eq(expected_rotation_seq))
            .filter(SessionColumn::State.eq(SessionState::Online.as_str()))
            .filter(SessionColumn::ExpiresAtMs.gt(rotation.now_ms))
            .exec(self.database())
            .await
            .map_err(storage_err)?;

        if result.rows_affected != 1 {
            let exists = Sessions::find_by_id(session_id.to_string())
                .filter(SessionColumn::WorkspaceId.eq(workspace_id.to_string()))
                .filter(SessionColumn::AppId.eq(app_id.to_string()))
                .one(self.database())
                .await
                .map_err(storage_err)?
                .is_some();
            return if exists {
                Err(DomainError::SessionRotationConflict)
            } else {
                Err(DomainError::NotFound {
                    entity: "active_session",
                })
            };
        }

        // Read back only the exact generation written by this rotation; a
        // concurrent later rotation must not leak its token hash to this caller.
        let row = Sessions::find_by_id(session_id.to_string())
            .filter(SessionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(SessionColumn::AppId.eq(app_id.to_string()))
            .filter(SessionColumn::TokenHash.eq(rotation.new_token_hash.clone()))
            .filter(SessionColumn::RotationSeq.eq(next_seq))
            .one(self.database())
            .await
            .map_err(storage_err)?
            .ok_or(DomainError::SessionRotationConflict)?;
        active_session_from_model(row)
    }

    async fn update_session_state(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        session_id: Uuid,
        state: SessionState,
    ) -> DomainResult<ActiveSession> {
        let current = Sessions::find_by_id(session_id.to_string())
            .filter(SessionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(SessionColumn::AppId.eq(app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?
            .ok_or(DomainError::NotFound {
                entity: "active_session",
            })?;
        let mut session = active_session_from_model(current)?;
        if !session_state_transition_allowed(session.state, state) {
            return Err(DomainError::InvalidStatusTransition {
                entity: "active_session",
                from: session.state.as_str(),
                to: state.as_str(),
            });
        }
        let updated = Sessions::update_many()
            .col_expr(SessionColumn::State, Expr::value(state.as_str().to_owned()))
            .filter(SessionColumn::Id.eq(session_id.to_string()))
            .filter(SessionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(SessionColumn::AppId.eq(app_id.to_string()))
            .filter(SessionColumn::State.eq(session.state.as_str()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        if updated.rows_affected != 1 {
            let latest = self
                .get_active_session(workspace_id, app_id, session_id)
                .await?
                .ok_or(DomainError::NotFound {
                    entity: "active_session",
                })?;
            if latest.state != state {
                return Err(DomainError::InvalidStatusTransition {
                    entity: "active_session",
                    from: latest.state.as_str(),
                    to: state.as_str(),
                });
            }
            return Ok(latest);
        }
        session.state = state;
        Ok(session)
    }

    async fn list_active_sessions(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
    ) -> DomainResult<Vec<ActiveSession>> {
        let rows = Sessions::find()
            .filter(SessionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(SessionColumn::AppId.eq(app_id.to_string()))
            .filter(SessionColumn::State.eq(SessionState::Online.as_str()))
            .filter(SessionColumn::ExpiresAtMs.gt(now_ms()))
            .order_by_asc(SessionColumn::Id)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(active_session_from_model).collect()
    }

    async fn list_active_sessions_by_entitlement(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
    ) -> DomainResult<Vec<ActiveSession>> {
        let rows = Sessions::find()
            .filter(SessionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(SessionColumn::AppId.eq(app_id.to_string()))
            .filter(SessionColumn::EntitlementId.eq(entitlement_id.to_string()))
            .filter(SessionColumn::State.eq(SessionState::Online.as_str()))
            .order_by_asc(SessionColumn::Id)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(active_session_from_model).collect()
    }

    async fn update_device_last_seen(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        device_id: Uuid,
        last_ip: Option<&str>,
        now_ms: i64,
    ) -> DomainResult<()> {
        let mut update =
            Devices::update_many().col_expr(DeviceColumn::LastSeenAtMs, Expr::value(now_ms));
        if let Some(ip) = last_ip {
            update = update.col_expr(DeviceColumn::LastIp, Expr::value(ip.to_owned()));
        }
        let result = update
            .filter(DeviceColumn::Id.eq(device_id.to_string()))
            .filter(DeviceColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(DeviceColumn::AppId.eq(app_id.to_string()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        if result.rows_affected != 1 {
            return Err(DomainError::NotFound {
                entity: "device_binding",
            });
        }
        Ok(())
    }

    async fn kick_sessions_by_entitlement(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
    ) -> DomainResult<Vec<Uuid>> {
        let txn: DatabaseTransaction = self.database().begin().await.map_err(storage_err)?;
        let rows = Sessions::find()
            .filter(SessionColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(SessionColumn::AppId.eq(app_id.to_string()))
            .filter(SessionColumn::EntitlementId.eq(entitlement_id.to_string()))
            .filter(SessionColumn::State.eq(SessionState::Online.as_str()))
            .order_by_asc(SessionColumn::Id)
            .all(&txn)
            .await
            .map_err(storage_err)?;
        let mut ids = Vec::with_capacity(rows.len());
        for row in rows {
            let session = active_session_from_model(row)?;
            ids.push(session.id);
        }
        if !ids.is_empty() {
            let id_strings: Vec<String> = ids.iter().map(ToString::to_string).collect();
            Sessions::update_many()
                .col_expr(
                    SessionColumn::State,
                    Expr::value(SessionState::Kicked.as_str().to_owned()),
                )
                .filter(SessionColumn::Id.is_in(id_strings))
                .filter(SessionColumn::WorkspaceId.eq(workspace_id.to_string()))
                .filter(SessionColumn::AppId.eq(app_id.to_string()))
                .filter(SessionColumn::EntitlementId.eq(entitlement_id.to_string()))
                .filter(SessionColumn::State.eq(SessionState::Online.as_str()))
                .exec(&txn)
                .await
                .map_err(storage_err)?;
        }
        txn.commit().await.map_err(storage_err)?;
        Ok(ids)
    }
}
