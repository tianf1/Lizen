//! `LicensingRepo` implementation: transactional license key batches, atomic
//! anti-double-spend redemption, subjects, and entitlements.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use lizen_domain::{
    ApplyRebindRequest, ApplyRebindResult, DeviceBinding, DeviceStatus, DomainError, DomainResult,
    Entitlement, EntitlementKind, EntitlementStatus, LicenseKey, LicenseKeyQuery, LicenseKeyStatus,
    LicensingRepo, NewEntitlement, NewLicenseKey, NewSubject, RedeemLicenseKeyRequest,
    RedeemLicenseKeyResult, SessionState, Subject, SubjectStatus, SubjectType,
};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveValue::Set, ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, DbBackend,
    EntityTrait, QueryFilter, QueryOrder, QuerySelect, TransactionTrait,
};
use uuid::Uuid;

use crate::entities::active_sessions::{Column as SessionColumn, Entity as Sessions};
use crate::entities::applications::{Column as ApplicationColumn, Entity as Applications};
use crate::entities::device_bindings::{
    ActiveModel as DeviceActiveModel, Column as DeviceColumn, Entity as Devices,
};
use crate::entities::entitlements::{
    ActiveModel as EntitlementActiveModel, Column as EntitlementColumn, Entity as Entitlements,
};
use crate::entities::license_keys::{
    ActiveModel as LicenseKeyActiveModel, Column as LicenseKeyColumn, Entity as LicenseKeys,
};
use crate::entities::subjects::{
    ActiveModel as SubjectActiveModel, Column as SubjectColumn, Entity as Subjects,
};

use super::convert::{
    active_session_from_model, entitlement_from_model, license_key_from_model, subject_from_model,
};
use super::{decode_enum, map_unique_violation, storage_err, SeaOrmStore};

/// Conditions under which a license key may transition status via the admin
/// API. `Redeemed` is reachable only through `redeem_license_key_atomic`.
fn status_transition_allowed(from: LicenseKeyStatus, to: LicenseKeyStatus) -> bool {
    if from == to {
        return true;
    }
    matches!(
        (from, to),
        (
            LicenseKeyStatus::Unused,
            LicenseKeyStatus::Frozen | LicenseKeyStatus::Revoked
        ) | (
            LicenseKeyStatus::Frozen,
            LicenseKeyStatus::Unused | LicenseKeyStatus::Revoked
        ) | (LicenseKeyStatus::Redeemed, LicenseKeyStatus::Revoked)
    )
}

/// Applies the key's grant to a fresh entitlement's fields.
fn granted_expiry(
    kind: EntitlementKind,
    now_ms: i64,
    grant_duration_sec: i64,
) -> DomainResult<Option<i64>> {
    match kind {
        EntitlementKind::Duration | EntitlementKind::Subscription => {
            let grant_ms = grant_duration_sec.checked_mul(1_000).ok_or_else(|| {
                DomainError::InvalidInput("grant_duration_sec overflows milliseconds".to_owned())
            })?;
            Ok(Some(now_ms.saturating_add(grant_ms)))
        }
        EntitlementKind::Permanent | EntitlementKind::UsageCount => Ok(None),
    }
}

enum ApplyOutcome {
    Redeemed(Box<RedeemLicenseKeyResult>),
    Conflict,
}

enum RedeemError {
    Domain(DomainError),
    Db(sea_orm::DbErr),
}

impl From<DomainError> for RedeemError {
    fn from(error: DomainError) -> Self {
        Self::Domain(error)
    }
}

const REDEEM_MAX_ATTEMPTS: usize = 80;
const REDEEM_RETRY_BUDGET: Duration = Duration::from_secs(10);

fn is_retryable_db_error(error: &sea_orm::DbErr) -> bool {
    let message = error.to_string().to_ascii_lowercase();
    message.contains("locked")
        || message.contains("busy")
        || message.contains("deadlock")
        || message.contains("serialization")
        || message.contains("could not serialize")
        || message.contains("lock wait timeout")
        || message.contains("lock timeout")
        || message.contains("try again")
}

fn new_anonymous_subject(
    subject_id: Uuid,
    request: &RedeemLicenseKeyRequest,
) -> (Subject, SubjectActiveModel) {
    let subject = Subject {
        id: subject_id,
        workspace_id: request.workspace_id,
        app_id: request.app_id,
        subject_type: SubjectType::AnonymousKey,
        username: None,
        email: None,
        password_hash: None,
        status: SubjectStatus::Active,
        ban_reason: None,
        created_at_ms: request.now_ms,
        last_login_at_ms: None,
    };
    let active = SubjectActiveModel {
        id: Set(subject.id.to_string()),
        workspace_id: Set(subject.workspace_id.to_string()),
        app_id: Set(subject.app_id.to_string()),
        subject_type: Set(subject.subject_type.as_str().to_owned()),
        username: Set(None),
        email: Set(None),
        password_hash: Set(None),
        status: Set(subject.status.as_str().to_owned()),
        ban_reason: Set(None),
        created_at_ms: Set(subject.created_at_ms),
        last_login_at_ms: Set(None),
    };
    (subject, active)
}

#[allow(clippy::too_many_lines)]
async fn apply_redemption(
    txn: &DatabaseTransaction,
    request: &RedeemLicenseKeyRequest,
) -> Result<ApplyOutcome, RedeemError> {
    let workspace_id = request.workspace_id.to_string();
    let app_id = request.app_id.to_string();
    let key_id = request.license_key_id.to_string();

    // The subject id must be known up front so the conditional UPDATE can
    // stamp `redeemed_by_subject_id` in the same statement.
    let subject_id = request.existing_subject_id.unwrap_or_else(Uuid::now_v7);

    // ------------------------------------------------------------------
    // 1) Resolve or create the subject. New anonymous subjects are inserted
    //    inside the transaction; if the key loses the redemption race the
    //    whole transaction rolls back and the subject disappears with it.
    // ------------------------------------------------------------------
    let subject = if let Some(existing_subject_id) = request.existing_subject_id {
        let row = Subjects::find_by_id(existing_subject_id.to_string())
            .filter(SubjectColumn::WorkspaceId.eq(workspace_id.clone()))
            .filter(SubjectColumn::AppId.eq(app_id.clone()))
            .one(txn)
            .await
            .map_err(RedeemError::Db)?
            .ok_or(RedeemError::Domain(DomainError::NotFound {
                entity: "subject",
            }))?;
        let subject = subject_from_model(row)?;
        if subject.status != SubjectStatus::Active {
            return Err(RedeemError::Domain(DomainError::InvalidInput(
                "subject is not active".to_owned(),
            )));
        }
        subject
    } else {
        let (subject, active) = new_anonymous_subject(subject_id, request);
        Subjects::insert(active)
            .exec(txn)
            .await
            .map_err(RedeemError::Db)?;
        subject
    };

    // ------------------------------------------------------------------
    // 2) Conditional state transition — the anti-double-spend gate.
    //    Only an `unused` key inside (workspace_id, app_id) can match.
    // ------------------------------------------------------------------
    let updated = LicenseKeys::update_many()
        .col_expr(
            LicenseKeyColumn::Status,
            Expr::value(LicenseKeyStatus::Redeemed.as_str().to_owned()),
        )
        .col_expr(
            LicenseKeyColumn::RedeemedBySubjectId,
            Expr::value(subject.id.to_string()),
        )
        .col_expr(
            LicenseKeyColumn::RedeemedAtMs,
            Expr::value(Some(request.now_ms)),
        )
        .filter(LicenseKeyColumn::Id.eq(key_id.clone()))
        .filter(LicenseKeyColumn::WorkspaceId.eq(workspace_id.clone()))
        .filter(LicenseKeyColumn::AppId.eq(app_id.clone()))
        .filter(LicenseKeyColumn::Status.eq(LicenseKeyStatus::Unused.as_str()))
        .exec(txn)
        .await
        .map_err(RedeemError::Db)?;

    if updated.rows_affected != 1 {
        return Ok(ApplyOutcome::Conflict);
    }

    // ------------------------------------------------------------------
    // 3) Read back the redeemed key inside the same transaction.
    // ------------------------------------------------------------------
    let key_row = LicenseKeys::find_by_id(key_id)
        .one(txn)
        .await
        .map_err(RedeemError::Db)?
        .ok_or(RedeemError::Domain(DomainError::NotFound {
            entity: "license_key",
        }))?;
    let key = license_key_from_model(key_row)?;

    if key.workspace_id != request.workspace_id || key.app_id != request.app_id {
        return Err(RedeemError::Domain(
            DomainError::WorkspaceIsolationViolation,
        ));
    }

    // ------------------------------------------------------------------
    // 4) Create a new entitlement or stack the grant onto an existing one.
    // ------------------------------------------------------------------
    let entitlement = if let Some(existing_entitlement_id) = request.existing_entitlement_id {
        // Lock the entitlement row for PostgreSQL/MySQL so concurrent stacking
        // (and concurrent freezes/deletes) serialize instead of losing updates.
        // SQLite ignores FOR UPDATE; its WAL write-lock upgrade plus the outer
        // retry loop provides the equivalent serializability.
        let mut select = Entitlements::find_by_id(existing_entitlement_id.to_string())
            .filter(EntitlementColumn::WorkspaceId.eq(workspace_id.clone()))
            .filter(EntitlementColumn::AppId.eq(app_id.clone()));
        if txn.get_database_backend() != DbBackend::Sqlite {
            select = select.lock_exclusive();
        }
        let row = select
            .one(txn)
            .await
            .map_err(RedeemError::Db)?
            .ok_or(RedeemError::Domain(DomainError::NotFound {
                entity: "entitlement",
            }))?;
        let mut entitlement = entitlement_from_model(row)?;
        if entitlement.subject_id != subject.id {
            return Err(RedeemError::Domain(DomainError::InvalidInput(
                "entitlement does not belong to the redeeming subject".to_owned(),
            )));
        }
        match entitlement.status {
            EntitlementStatus::Revoked => {
                return Err(RedeemError::Domain(DomainError::InvalidInput(
                    "revoked entitlement cannot be extended".to_owned(),
                )));
            }
            EntitlementStatus::Frozen => {
                return Err(RedeemError::Domain(DomainError::InvalidInput(
                    "frozen entitlement cannot be extended".to_owned(),
                )));
            }
            EntitlementStatus::Active | EntitlementStatus::Expired => {}
        }

        // Only compatible grant kinds may be stacked; incompatible
        // combinations are rejected before any mutation, so the transaction
        // rolls back and the license key remains `unused`.
        let compatible = matches!(
            (entitlement.kind, key.kind),
            (
                EntitlementKind::Duration | EntitlementKind::Subscription,
                EntitlementKind::Duration | EntitlementKind::Subscription
            ) | (EntitlementKind::Permanent, EntitlementKind::Permanent)
                | (EntitlementKind::UsageCount, EntitlementKind::UsageCount)
        );
        if !compatible {
            return Err(RedeemError::Domain(DomainError::InvalidInput(format!(
                "license key kind {} cannot extend entitlement kind {}",
                lizen_domain::entitlement_kind_to_db(key.kind),
                lizen_domain::entitlement_kind_to_db(entitlement.kind)
            ))));
        }

        match key.kind {
            EntitlementKind::Duration | EntitlementKind::Subscription => {
                let grant_ms = key.grant_duration_sec.checked_mul(1_000).ok_or_else(|| {
                    DomainError::InvalidInput(
                        "grant_duration_sec overflows milliseconds".to_owned(),
                    )
                })?;
                let base = entitlement
                    .expires_at_ms
                    .map_or(request.now_ms, |current| current.max(request.now_ms));
                entitlement.expires_at_ms = Some(base.saturating_add(grant_ms));
            }
            EntitlementKind::Permanent => {
                entitlement.expires_at_ms = None;
            }
            EntitlementKind::UsageCount => {
                entitlement.remaining_uses =
                    entitlement.remaining_uses.saturating_add(key.grant_uses);
            }
        }
        entitlement.status = EntitlementStatus::Active;
        entitlement.max_devices = entitlement.max_devices.max(key.max_devices);
        entitlement.max_concurrent = entitlement.max_concurrent.max(key.max_concurrent);
        entitlement.updated_at_ms = request.now_ms;

        let stacked = Entitlements::update_many()
            .col_expr(
                EntitlementColumn::ExpiresAtMs,
                Expr::value(entitlement.expires_at_ms),
            )
            .col_expr(
                EntitlementColumn::RemainingUses,
                Expr::value(entitlement.remaining_uses),
            )
            .col_expr(
                EntitlementColumn::MaxDevices,
                Expr::value(entitlement.max_devices),
            )
            .col_expr(
                EntitlementColumn::MaxConcurrent,
                Expr::value(entitlement.max_concurrent),
            )
            .col_expr(
                EntitlementColumn::Status,
                Expr::value(entitlement.status.as_str().to_owned()),
            )
            .col_expr(
                EntitlementColumn::UpdatedAtMs,
                Expr::value(entitlement.updated_at_ms),
            )
            .filter(EntitlementColumn::Id.eq(entitlement.id.to_string()))
            .filter(EntitlementColumn::WorkspaceId.eq(workspace_id.clone()))
            .filter(EntitlementColumn::AppId.eq(app_id.clone()))
            .filter(EntitlementColumn::SubjectId.eq(subject.id.to_string()))
            .filter(EntitlementColumn::Status.is_in([
                EntitlementStatus::Active.as_str(),
                EntitlementStatus::Expired.as_str(),
            ]))
            .exec(txn)
            .await
            .map_err(RedeemError::Db)?;
        if stacked.rows_affected != 1 {
            return Err(RedeemError::Domain(DomainError::ConcurrentModification {
                entity: "entitlement",
            }));
        }

        entitlement
    } else {
        let entitlement = Entitlement {
            id: Uuid::now_v7(),
            workspace_id: request.workspace_id,
            app_id: request.app_id,
            subject_id: subject.id,
            plan_code: key.plan_code.clone(),
            kind: key.kind,
            expires_at_ms: granted_expiry(key.kind, request.now_ms, key.grant_duration_sec)?,
            remaining_uses: if key.kind == EntitlementKind::UsageCount {
                key.grant_uses
            } else {
                0
            },
            max_devices: key.max_devices,
            max_concurrent: key.max_concurrent,
            unbind_used_count: 0,
            status: EntitlementStatus::Active,
            custom_meta_json: None,
            created_at_ms: request.now_ms,
            updated_at_ms: request.now_ms,
        };
        let active = EntitlementActiveModel {
            id: Set(entitlement.id.to_string()),
            workspace_id: Set(entitlement.workspace_id.to_string()),
            app_id: Set(entitlement.app_id.to_string()),
            subject_id: Set(entitlement.subject_id.to_string()),
            plan_code: Set(entitlement.plan_code.clone()),
            kind: Set(lizen_domain::entitlement_kind_to_db(entitlement.kind).to_owned()),
            expires_at_ms: Set(entitlement.expires_at_ms),
            remaining_uses: Set(entitlement.remaining_uses),
            max_devices: Set(entitlement.max_devices),
            max_concurrent: Set(entitlement.max_concurrent),
            unbind_used_count: Set(0),
            status: Set(entitlement.status.as_str().to_owned()),
            custom_meta_json: Set(None),
            created_at_ms: Set(entitlement.created_at_ms),
            updated_at_ms: Set(entitlement.updated_at_ms),
        };
        Entitlements::insert(active)
            .exec(txn)
            .await
            .map_err(RedeemError::Db)?;
        entitlement
    };

    Ok(ApplyOutcome::Redeemed(Box::new(RedeemLicenseKeyResult {
        license_key: key,
        subject,
        entitlement,
    })))
}

#[async_trait]
impl LicensingRepo for SeaOrmStore {
    async fn create_license_keys_batch(
        &self,
        keys: &[NewLicenseKey],
    ) -> DomainResult<Vec<LicenseKey>> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }

        let mut seen_hashes: HashSet<&str> = HashSet::with_capacity(keys.len());
        let mut checked_pairs: HashSet<(Uuid, Uuid)> = HashSet::new();
        for key in keys {
            if key.key_hash.is_empty() || key.key_prefix.is_empty() {
                return Err(DomainError::InvalidInput(
                    "license key hash and prefix must not be empty".to_owned(),
                ));
            }
            if key.grant_duration_sec < 0
                || key.grant_uses < 0
                || key.max_devices < 0
                || key.max_concurrent < 0
            {
                return Err(DomainError::InvalidInput(
                    "license key grants and limits must not be negative".to_owned(),
                ));
            }
            if !seen_hashes.insert(key.key_hash.as_str()) {
                return Err(DomainError::AlreadyExists {
                    entity: "license_key",
                    field: "key_hash",
                });
            }
            if checked_pairs.insert((key.workspace_id, key.app_id)) {
                let application = Applications::find_by_id(key.app_id.to_string())
                    .filter(ApplicationColumn::WorkspaceId.eq(key.workspace_id.to_string()))
                    .one(self.database())
                    .await
                    .map_err(storage_err)?;
                if application.is_none() {
                    return Err(DomainError::NotFound {
                        entity: "application",
                    });
                }
            }
        }

        let created_at_ms = lizen_domain::now_ms();
        let mut created = Vec::with_capacity(keys.len());
        let mut actives = Vec::with_capacity(keys.len());
        for key in keys {
            let id = Uuid::now_v7();
            let domain_key = LicenseKey {
                id,
                workspace_id: key.workspace_id,
                app_id: key.app_id,
                key_hash: key.key_hash.clone(),
                key_prefix: key.key_prefix.clone(),
                batch_id: key.batch_id,
                kind: key.kind,
                grant_duration_sec: key.grant_duration_sec,
                grant_uses: key.grant_uses,
                plan_code: key.plan_code.clone(),
                max_devices: key.max_devices,
                max_concurrent: key.max_concurrent,
                agent_id: key.agent_id,
                status: LicenseKeyStatus::Unused,
                redeemed_by_subject_id: None,
                redeemed_at_ms: None,
                created_at_ms,
            };
            actives.push(LicenseKeyActiveModel {
                id: Set(domain_key.id.to_string()),
                workspace_id: Set(domain_key.workspace_id.to_string()),
                app_id: Set(domain_key.app_id.to_string()),
                key_hash: Set(domain_key.key_hash.clone()),
                key_prefix: Set(domain_key.key_prefix.clone()),
                batch_id: Set(domain_key.batch_id.to_string()),
                kind: Set(lizen_domain::entitlement_kind_to_db(domain_key.kind).to_owned()),
                grant_duration_sec: Set(domain_key.grant_duration_sec),
                grant_uses: Set(domain_key.grant_uses),
                plan_code: Set(domain_key.plan_code.clone()),
                max_devices: Set(domain_key.max_devices),
                max_concurrent: Set(domain_key.max_concurrent),
                agent_id: Set(domain_key.agent_id.map(|id| id.to_string())),
                status: Set(domain_key.status.as_str().to_owned()),
                redeemed_by_subject_id: Set(None),
                redeemed_at_ms: Set(None),
                created_at_ms: Set(domain_key.created_at_ms),
            });
            created.push(domain_key);
        }

        let txn = self.database().begin().await.map_err(storage_err)?;
        LicenseKeys::insert_many(actives)
            .exec(&txn)
            .await
            .map_err(|e| map_unique_violation(&e, "license_key", "key_hash"))?;
        txn.commit().await.map_err(storage_err)?;

        Ok(created)
    }

    async fn list_license_keys(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        query: &LicenseKeyQuery,
    ) -> DomainResult<Vec<LicenseKey>> {
        let mut select = LicenseKeys::find()
            .filter(LicenseKeyColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(LicenseKeyColumn::AppId.eq(app_id.to_string()));
        if let Some(batch_id) = query.batch_id {
            select = select.filter(LicenseKeyColumn::BatchId.eq(batch_id.to_string()));
        }
        if let Some(status) = query.status {
            select = select.filter(LicenseKeyColumn::Status.eq(status.as_str()));
        }
        let rows = select
            .order_by_desc(LicenseKeyColumn::CreatedAtMs)
            .order_by_desc(LicenseKeyColumn::Id)
            .limit(query.limit)
            .offset(query.offset)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(license_key_from_model).collect()
    }

    async fn get_license_key(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        license_key_id: Uuid,
    ) -> DomainResult<Option<LicenseKey>> {
        let row = LicenseKeys::find_by_id(license_key_id.to_string())
            .filter(LicenseKeyColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(LicenseKeyColumn::AppId.eq(app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(license_key_from_model).transpose()
    }

    async fn update_license_key_status(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        license_key_id: Uuid,
        new_status: LicenseKeyStatus,
    ) -> DomainResult<LicenseKey> {
        let current = self
            .get_license_key(workspace_id, app_id, license_key_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "license_key",
            })?;
        if !status_transition_allowed(current.status, new_status) {
            return Err(DomainError::InvalidStatusTransition {
                entity: "license_key",
                from: current.status.as_str(),
                to: new_status.as_str(),
            });
        }

        // Guard against a concurrent redemption/update by pinning the status
        // observed above in the WHERE clause.
        let result = LicenseKeys::update_many()
            .col_expr(
                LicenseKeyColumn::Status,
                Expr::value(new_status.as_str().to_owned()),
            )
            .filter(LicenseKeyColumn::Id.eq(license_key_id.to_string()))
            .filter(LicenseKeyColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(LicenseKeyColumn::AppId.eq(app_id.to_string()))
            .filter(LicenseKeyColumn::Status.eq(current.status.as_str()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;

        if result.rows_affected != 1 && current.status != new_status {
            let latest = self
                .get_license_key(workspace_id, app_id, license_key_id)
                .await?
                .ok_or(DomainError::NotFound {
                    entity: "license_key",
                })?;
            if latest.status != new_status {
                return Err(DomainError::InvalidStatusTransition {
                    entity: "license_key",
                    from: latest.status.as_str(),
                    to: new_status.as_str(),
                });
            }
        }

        let row = LicenseKeys::find_by_id(license_key_id.to_string())
            .filter(LicenseKeyColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(LicenseKeyColumn::AppId.eq(app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?
            .ok_or(DomainError::NotFound {
                entity: "license_key",
            })?;
        license_key_from_model(row)
    }

    async fn redeem_license_key_atomic(
        &self,
        request: &RedeemLicenseKeyRequest,
    ) -> DomainResult<RedeemLicenseKeyResult> {
        // Retry budget for transient write contention. On SQLite WAL a
        // deferred transaction that loses the write-lock race reports
        // SQLITE_BUSY / SQLITE_BUSY_SNAPSHOT; retrying re-reads the freshly
        // committed state and makes the conditional UPDATE observe
        // `status = 'redeemed'` (rows_affected == 0).
        let started = Instant::now();
        let mut last_error: Option<String> = None;

        for attempt in 0..REDEEM_MAX_ATTEMPTS {
            if started.elapsed() >= REDEEM_RETRY_BUDGET {
                break;
            }
            let txn = match self.database().begin().await {
                Ok(txn) => txn,
                Err(error) if is_retryable_db_error(&error) => {
                    last_error = Some(error.to_string());
                    sleep_backoff(attempt, started).await;
                    continue;
                }
                Err(error) => return Err(storage_err(error)),
            };

            match apply_redemption(&txn, request).await {
                Ok(ApplyOutcome::Redeemed(result)) => match txn.commit().await {
                    Ok(()) => return Ok(*result),
                    Err(error) if is_retryable_db_error(&error) => {
                        last_error = Some(error.to_string());
                        sleep_backoff(attempt, started).await;
                    }
                    Err(error) => return Err(storage_err(error)),
                },
                Ok(ApplyOutcome::Conflict) => {
                    // The conditional UPDATE matched zero rows; nothing was
                    // modified, so roll back and diagnose on a fresh snapshot.
                    let _ = txn.rollback().await;
                    return self.diagnose_redemption_conflict(request).await;
                }
                Err(RedeemError::Domain(error)) => {
                    let _ = txn.rollback().await;
                    return Err(error);
                }
                Err(RedeemError::Db(error)) if is_retryable_db_error(&error) => {
                    let _ = txn.rollback().await;
                    last_error = Some(error.to_string());
                    sleep_backoff(attempt, started).await;
                }
                Err(RedeemError::Db(error)) => {
                    let _ = txn.rollback().await;
                    return Err(storage_err(error));
                }
            }
        }

        let detail = last_error
            .unwrap_or_else(|| "retry deadline reached before an attempt completed".to_owned());
        Err(DomainError::Storage(format!(
            "license key redemption exceeded its retry budget (last error: {detail})"
        )))
    }

    async fn create_subject(&self, new: &NewSubject) -> DomainResult<Subject> {
        match new.subject_type {
            SubjectType::RegisteredUser => {
                let Some(username) = new.username.as_deref() else {
                    return Err(DomainError::InvalidInput(
                        "registered user requires a username".to_owned(),
                    ));
                };
                if username.trim().is_empty() {
                    return Err(DomainError::InvalidInput(
                        "username must not be empty".to_owned(),
                    ));
                }
            }
            SubjectType::AnonymousKey => {
                if new.username.is_some() {
                    return Err(DomainError::InvalidInput(
                        "anonymous key subject must not have a username".to_owned(),
                    ));
                }
            }
        }

        let application = Applications::find_by_id(new.app_id.to_string())
            .filter(ApplicationColumn::WorkspaceId.eq(new.workspace_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        if application.is_none() {
            return Err(DomainError::NotFound {
                entity: "application",
            });
        }

        let subject = Subject {
            id: Uuid::now_v7(),
            workspace_id: new.workspace_id,
            app_id: new.app_id,
            subject_type: new.subject_type,
            username: new.username.clone(),
            email: new.email.clone(),
            password_hash: new.password_hash.clone(),
            status: new.status,
            ban_reason: new.ban_reason.clone(),
            created_at_ms: lizen_domain::now_ms(),
            last_login_at_ms: None,
        };
        let active = SubjectActiveModel {
            id: Set(subject.id.to_string()),
            workspace_id: Set(subject.workspace_id.to_string()),
            app_id: Set(subject.app_id.to_string()),
            subject_type: Set(subject.subject_type.as_str().to_owned()),
            username: Set(subject.username.clone()),
            email: Set(subject.email.clone()),
            password_hash: Set(subject.password_hash.clone()),
            status: Set(subject.status.as_str().to_owned()),
            ban_reason: Set(subject.ban_reason.clone()),
            created_at_ms: Set(subject.created_at_ms),
            last_login_at_ms: Set(None),
        };
        Subjects::insert(active)
            .exec(self.database())
            .await
            .map_err(|e| map_unique_violation(&e, "subject", "username"))?;
        Ok(subject)
    }

    async fn get_subject(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
    ) -> DomainResult<Option<Subject>> {
        let row = Subjects::find_by_id(subject_id.to_string())
            .filter(SubjectColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(SubjectColumn::AppId.eq(app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(subject_from_model).transpose()
    }

    async fn find_subject_by_username(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        username: &str,
    ) -> DomainResult<Option<Subject>> {
        let row = Subjects::find()
            .filter(SubjectColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(SubjectColumn::AppId.eq(app_id.to_string()))
            .filter(SubjectColumn::Username.eq(username))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(subject_from_model).transpose()
    }

    async fn update_subject_status(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
        status: SubjectStatus,
        ban_reason: Option<&str>,
    ) -> DomainResult<Subject> {
        let current = self
            .get_subject(workspace_id, app_id, subject_id)
            .await?
            .ok_or(DomainError::NotFound { entity: "subject" })?;
        Subjects::update_many()
            .col_expr(
                SubjectColumn::Status,
                Expr::value(status.as_str().to_owned()),
            )
            .col_expr(
                SubjectColumn::BanReason,
                Expr::value(ban_reason.map(str::to_owned)),
            )
            .filter(SubjectColumn::Id.eq(subject_id.to_string()))
            .filter(SubjectColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(SubjectColumn::AppId.eq(app_id.to_string()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        Ok(Subject {
            status,
            ban_reason: ban_reason.map(str::to_owned),
            ..current
        })
    }

    async fn delete_subject(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
    ) -> DomainResult<bool> {
        let result = Subjects::delete_many()
            .filter(SubjectColumn::Id.eq(subject_id.to_string()))
            .filter(SubjectColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(SubjectColumn::AppId.eq(app_id.to_string()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        Ok(result.rows_affected > 0)
    }

    async fn create_entitlement(&self, new: &NewEntitlement) -> DomainResult<Entitlement> {
        if new.remaining_uses < 0 || new.max_devices < 0 || new.max_concurrent < 0 {
            return Err(DomainError::InvalidInput(
                "entitlement limits and remaining uses must not be negative".to_owned(),
            ));
        }
        let subject = self
            .get_subject(new.workspace_id, new.app_id, new.subject_id)
            .await?
            .ok_or(DomainError::NotFound { entity: "subject" })?;
        if subject.id != new.subject_id {
            return Err(DomainError::WorkspaceIsolationViolation);
        }
        let timestamp = lizen_domain::now_ms();
        let entitlement = Entitlement {
            id: Uuid::now_v7(),
            workspace_id: new.workspace_id,
            app_id: new.app_id,
            subject_id: new.subject_id,
            plan_code: new.plan_code.clone(),
            kind: new.kind,
            expires_at_ms: new.expires_at_ms,
            remaining_uses: new.remaining_uses,
            max_devices: new.max_devices,
            max_concurrent: new.max_concurrent,
            unbind_used_count: 0,
            status: new.status,
            custom_meta_json: new.custom_meta_json.clone(),
            created_at_ms: timestamp,
            updated_at_ms: timestamp,
        };
        let active = EntitlementActiveModel {
            id: Set(entitlement.id.to_string()),
            workspace_id: Set(entitlement.workspace_id.to_string()),
            app_id: Set(entitlement.app_id.to_string()),
            subject_id: Set(entitlement.subject_id.to_string()),
            plan_code: Set(entitlement.plan_code.clone()),
            kind: Set(lizen_domain::entitlement_kind_to_db(entitlement.kind).to_owned()),
            expires_at_ms: Set(entitlement.expires_at_ms),
            remaining_uses: Set(entitlement.remaining_uses),
            max_devices: Set(entitlement.max_devices),
            max_concurrent: Set(entitlement.max_concurrent),
            unbind_used_count: Set(0),
            status: Set(entitlement.status.as_str().to_owned()),
            custom_meta_json: Set(entitlement.custom_meta_json.clone()),
            created_at_ms: Set(entitlement.created_at_ms),
            updated_at_ms: Set(entitlement.updated_at_ms),
        };
        Entitlements::insert(active)
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        Ok(entitlement)
    }

    async fn get_entitlement(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
    ) -> DomainResult<Option<Entitlement>> {
        let row = Entitlements::find_by_id(entitlement_id.to_string())
            .filter(EntitlementColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(EntitlementColumn::AppId.eq(app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(entitlement_from_model).transpose()
    }

    async fn list_entitlements_by_subject(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
    ) -> DomainResult<Vec<Entitlement>> {
        let rows = Entitlements::find()
            .filter(EntitlementColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(EntitlementColumn::AppId.eq(app_id.to_string()))
            .filter(EntitlementColumn::SubjectId.eq(subject_id.to_string()))
            .order_by_asc(EntitlementColumn::CreatedAtMs)
            .order_by_asc(EntitlementColumn::Id)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(entitlement_from_model).collect()
    }

    async fn update_entitlement_status(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
        status: EntitlementStatus,
    ) -> DomainResult<Entitlement> {
        let current = self
            .get_entitlement(workspace_id, app_id, entitlement_id)
            .await?
            .ok_or(DomainError::NotFound {
                entity: "entitlement",
            })?;
        let updated_at_ms = lizen_domain::now_ms();
        Entitlements::update_many()
            .col_expr(
                EntitlementColumn::Status,
                Expr::value(status.as_str().to_owned()),
            )
            .col_expr(EntitlementColumn::UpdatedAtMs, Expr::value(updated_at_ms))
            .filter(EntitlementColumn::Id.eq(entitlement_id.to_string()))
            .filter(EntitlementColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(EntitlementColumn::AppId.eq(app_id.to_string()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        Ok(Entitlement {
            status,
            updated_at_ms,
            ..current
        })
    }

    async fn delete_entitlement(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
    ) -> DomainResult<bool> {
        let result = Entitlements::delete_many()
            .filter(EntitlementColumn::Id.eq(entitlement_id.to_string()))
            .filter(EntitlementColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(EntitlementColumn::AppId.eq(app_id.to_string()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        Ok(result.rows_affected > 0)
    }

    async fn find_license_key_by_hash(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        key_hash: &str,
    ) -> DomainResult<Option<LicenseKey>> {
        let row = LicenseKeys::find()
            .filter(LicenseKeyColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(LicenseKeyColumn::AppId.eq(app_id.to_string()))
            .filter(LicenseKeyColumn::KeyHash.eq(key_hash))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(license_key_from_model).transpose()
    }

    async fn list_subjects(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        limit: u64,
        offset: u64,
    ) -> DomainResult<Vec<Subject>> {
        let rows = Subjects::find()
            .filter(SubjectColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(SubjectColumn::AppId.eq(app_id.to_string()))
            .order_by_asc(SubjectColumn::CreatedAtMs)
            .order_by_asc(SubjectColumn::Id)
            .limit(limit)
            .offset(offset)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(subject_from_model).collect()
    }

    async fn update_subject_last_login(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        subject_id: Uuid,
        now_ms: i64,
    ) -> DomainResult<()> {
        let result = Subjects::update_many()
            .col_expr(SubjectColumn::LastLoginAtMs, Expr::value(Some(now_ms)))
            .filter(SubjectColumn::Id.eq(subject_id.to_string()))
            .filter(SubjectColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(SubjectColumn::AppId.eq(app_id.to_string()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        if result.rows_affected != 1 {
            return Err(DomainError::NotFound { entity: "subject" });
        }
        Ok(())
    }

    async fn consume_entitlement_usage(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        entitlement_id: Uuid,
        amount: i64,
        now_ms: i64,
    ) -> DomainResult<Entitlement> {
        if amount <= 0 {
            return Err(DomainError::InvalidInput(
                "usage amount must be positive".to_owned(),
            ));
        }

        // Single conditional UPDATE: concurrent consumers serialize on the row
        // and the WHERE guard prevents the quota from ever going negative.
        // SQLite autocommit writes can transiently report BUSY under heavy
        // contention, so retry only those transient errors within a bounded
        // budget; the statement itself remains the atomic guard.
        let started = Instant::now();
        let mut last_error: Option<String> = None;
        let mut updated = None;
        for attempt in 0..REDEEM_MAX_ATTEMPTS {
            if started.elapsed() >= REDEEM_RETRY_BUDGET {
                break;
            }
            match Entitlements::update_many()
                .col_expr(
                    EntitlementColumn::RemainingUses,
                    Expr::col(EntitlementColumn::RemainingUses).sub(amount),
                )
                .col_expr(EntitlementColumn::UpdatedAtMs, Expr::value(now_ms))
                .filter(EntitlementColumn::Id.eq(entitlement_id.to_string()))
                .filter(EntitlementColumn::WorkspaceId.eq(workspace_id.to_string()))
                .filter(EntitlementColumn::AppId.eq(app_id.to_string()))
                .filter(EntitlementColumn::Status.eq(EntitlementStatus::Active.as_str()))
                .filter(EntitlementColumn::Kind.eq("usage_count"))
                .filter(EntitlementColumn::RemainingUses.gte(amount))
                .filter(
                    Condition::any()
                        .add(EntitlementColumn::ExpiresAtMs.is_null())
                        .add(EntitlementColumn::ExpiresAtMs.gt(now_ms)),
                )
                .exec(self.database())
                .await
            {
                Ok(result) => {
                    updated = Some(result);
                    break;
                }
                Err(error) if is_retryable_db_error(&error) => {
                    last_error = Some(error.to_string());
                    sleep_backoff(attempt, started).await;
                }
                Err(error) => return Err(storage_err(error)),
            }
        }
        let Some(updated) = updated else {
            return Err(DomainError::Storage(format!(
                "usage consumption exceeded its retry budget (last error: {})",
                last_error.unwrap_or_else(|| "deadline reached".to_owned())
            )));
        };

        if updated.rows_affected != 1 {
            let row = Entitlements::find_by_id(entitlement_id.to_string())
                .filter(EntitlementColumn::WorkspaceId.eq(workspace_id.to_string()))
                .filter(EntitlementColumn::AppId.eq(app_id.to_string()))
                .one(self.database())
                .await
                .map_err(storage_err)?
                .ok_or(DomainError::NotFound {
                    entity: "entitlement",
                })?;
            let entitlement = entitlement_from_model(row)?;
            if entitlement.status != EntitlementStatus::Active {
                return Err(DomainError::EntitlementInactive {
                    status: entitlement.status,
                });
            }
            if entitlement
                .expires_at_ms
                .is_some_and(|expires_at_ms| expires_at_ms <= now_ms)
            {
                return Err(DomainError::EntitlementExpired);
            }
            if entitlement.kind != EntitlementKind::UsageCount {
                return Err(DomainError::InvalidInput(
                    "entitlement is not usage-count based".to_owned(),
                ));
            }
            return Err(DomainError::InsufficientUsageQuota {
                remaining: entitlement.remaining_uses,
                requested: amount,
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
        entitlement_from_model(row)
    }

    #[allow(clippy::too_many_lines)]
    async fn apply_rebind_atomic(
        &self,
        req: &ApplyRebindRequest,
    ) -> DomainResult<ApplyRebindResult> {
        let started = Instant::now();
        let mut last_error: Option<String> = None;

        for attempt in 0..REDEEM_MAX_ATTEMPTS {
            if started.elapsed() >= REDEEM_RETRY_BUDGET {
                break;
            }
            let txn = match self.database().begin().await {
                Ok(txn) => txn,
                Err(error) if is_retryable_db_error(&error) => {
                    last_error = Some(error.to_string());
                    sleep_backoff(attempt, started).await;
                    continue;
                }
                Err(error) => return Err(storage_err(error)),
            };

            match apply_rebind_once(&txn, req).await {
                Ok(result) => match txn.commit().await {
                    Ok(()) => return Ok(result),
                    Err(error) if is_retryable_db_error(&error) => {
                        last_error = Some(error.to_string());
                        sleep_backoff(attempt, started).await;
                    }
                    Err(error) => return Err(storage_err(error)),
                },
                Err(RedeemError::Domain(error)) => {
                    let _ = txn.rollback().await;
                    return Err(error);
                }
                Err(RedeemError::Db(error)) if is_retryable_db_error(&error) => {
                    let _ = txn.rollback().await;
                    last_error = Some(error.to_string());
                    sleep_backoff(attempt, started).await;
                }
                Err(RedeemError::Db(error)) => {
                    let _ = txn.rollback().await;
                    return Err(storage_err(error));
                }
            }
        }

        let detail = last_error
            .unwrap_or_else(|| "retry deadline reached before an attempt completed".to_owned());
        Err(DomainError::Storage(format!(
            "device rebind exceeded its retry budget (last error: {detail})"
        )))
    }
}

#[allow(clippy::too_many_lines)]
async fn apply_rebind_once(
    txn: &DatabaseTransaction,
    req: &ApplyRebindRequest,
) -> Result<ApplyRebindResult, RedeemError> {
    let workspace_id = req.workspace_id.to_string();
    let app_id = req.app_id.to_string();
    let entitlement_id = req.entitlement_id.to_string();
    if req.deduct_sec < 0 {
        return Err(RedeemError::Domain(DomainError::InvalidInput(
            "unbind_deduct_sec must not be negative".to_owned(),
        )));
    }

    // 1) Conditional increment: enforces the rebind limit atomically and
    //    rejects already-expired entitlements inside the same statement.
    let incremented = Entitlements::update_many()
        .col_expr(
            EntitlementColumn::UnbindUsedCount,
            Expr::col(EntitlementColumn::UnbindUsedCount).add(1),
        )
        .col_expr(EntitlementColumn::UpdatedAtMs, Expr::value(req.now_ms))
        .filter(EntitlementColumn::Id.eq(entitlement_id.clone()))
        .filter(EntitlementColumn::WorkspaceId.eq(workspace_id.clone()))
        .filter(EntitlementColumn::AppId.eq(app_id.clone()))
        .filter(EntitlementColumn::Status.eq(EntitlementStatus::Active.as_str()))
        .filter(EntitlementColumn::UnbindUsedCount.lt(req.max_unbind_count))
        .filter(
            Condition::any()
                .add(EntitlementColumn::ExpiresAtMs.is_null())
                .add(EntitlementColumn::ExpiresAtMs.gt(req.now_ms)),
        )
        .exec(txn)
        .await
        .map_err(RedeemError::Db)?;

    if incremented.rows_affected != 1 {
        let row = Entitlements::find_by_id(entitlement_id)
            .filter(EntitlementColumn::WorkspaceId.eq(workspace_id))
            .filter(EntitlementColumn::AppId.eq(app_id))
            .one(txn)
            .await
            .map_err(RedeemError::Db)?
            .ok_or(RedeemError::Domain(DomainError::NotFound {
                entity: "entitlement",
            }))?;
        let entitlement = entitlement_from_model(row)?;
        if entitlement.status != EntitlementStatus::Active {
            return Err(RedeemError::Domain(DomainError::EntitlementInactive {
                status: entitlement.status,
            }));
        }
        if entitlement
            .expires_at_ms
            .is_some_and(|expires_at_ms| expires_at_ms <= req.now_ms)
        {
            return Err(RedeemError::Domain(DomainError::EntitlementExpired));
        }
        if entitlement.unbind_used_count >= req.max_unbind_count {
            return Err(RedeemError::Domain(DomainError::RebindLimitExceeded {
                max_unbinds: req.max_unbind_count,
            }));
        }
        return Err(RedeemError::Domain(DomainError::ConcurrentModification {
            entity: "entitlement",
        }));
    }

    // 2) Reload the entitlement with the incremented counter.
    let row = Entitlements::find_by_id(entitlement_id.clone())
        .filter(EntitlementColumn::WorkspaceId.eq(workspace_id.clone()))
        .filter(EntitlementColumn::AppId.eq(app_id.clone()))
        .one(txn)
        .await
        .map_err(RedeemError::Db)?
        .ok_or(RedeemError::Domain(DomainError::NotFound {
            entity: "entitlement",
        }))?;
    let mut entitlement = entitlement_from_model(row)?;

    // 3) Deduct time from duration/subscription entitlements only.
    if matches!(
        entitlement.kind,
        EntitlementKind::Duration | EntitlementKind::Subscription
    ) {
        if let Some(expires_at_ms) = entitlement.expires_at_ms {
            let deduct_ms = req.deduct_sec.checked_mul(1_000).ok_or_else(|| {
                RedeemError::Domain(DomainError::InvalidInput(
                    "unbind_deduct_sec overflows milliseconds".to_owned(),
                ))
            })?;
            if deduct_ms > 0 {
                let new_expires_at_ms = expires_at_ms.saturating_sub(deduct_ms);
                if new_expires_at_ms <= req.now_ms {
                    return Err(RedeemError::Domain(DomainError::EntitlementExpired));
                }
                let updated = Entitlements::update_many()
                    .col_expr(
                        EntitlementColumn::ExpiresAtMs,
                        Expr::value(Some(new_expires_at_ms)),
                    )
                    .col_expr(EntitlementColumn::UpdatedAtMs, Expr::value(req.now_ms))
                    .filter(EntitlementColumn::Id.eq(entitlement_id.clone()))
                    .filter(EntitlementColumn::WorkspaceId.eq(workspace_id.clone()))
                    .filter(EntitlementColumn::AppId.eq(app_id.clone()))
                    .exec(txn)
                    .await
                    .map_err(RedeemError::Db)?;
                if updated.rows_affected != 1 {
                    return Err(RedeemError::Domain(DomainError::ConcurrentModification {
                        entity: "entitlement",
                    }));
                }
                entitlement.expires_at_ms = Some(new_expires_at_ms);
            }
        }
    }

    // 4) Mark the old device Unbound (must still be Active).
    let unbound = Devices::update_many()
        .col_expr(
            DeviceColumn::Status,
            Expr::value(DeviceStatus::Unbound.as_str().to_owned()),
        )
        .col_expr(DeviceColumn::LastSeenAtMs, Expr::value(req.now_ms))
        .filter(DeviceColumn::Id.eq(req.old_device_id.to_string()))
        .filter(DeviceColumn::WorkspaceId.eq(workspace_id.clone()))
        .filter(DeviceColumn::AppId.eq(app_id.clone()))
        .filter(DeviceColumn::EntitlementId.eq(entitlement_id.clone()))
        .filter(DeviceColumn::Status.eq(DeviceStatus::Active.as_str()))
        .exec(txn)
        .await
        .map_err(RedeemError::Db)?;
    if unbound.rows_affected != 1 {
        return Err(RedeemError::Domain(DomainError::ConcurrentModification {
            entity: "device_binding",
        }));
    }

    // 5) Insert the replacement device binding.
    let new_device = DeviceBinding {
        id: Uuid::now_v7(),
        workspace_id: req.workspace_id,
        app_id: req.app_id,
        entitlement_id: req.entitlement_id,
        factor_hashes: req.new_factor_hashes.clone(),
        device_label: req.new_device_label.clone(),
        status: DeviceStatus::Active,
        first_seen_at_ms: req.now_ms,
        last_seen_at_ms: req.now_ms,
        last_ip: req.new_last_ip.clone(),
    };
    let factor_hashes_json = serde_json::to_string(&new_device.factor_hashes)
        .map_err(|error| RedeemError::Domain(storage_err(error)))?;
    Devices::insert(DeviceActiveModel {
        id: Set(new_device.id.to_string()),
        workspace_id: Set(new_device.workspace_id.to_string()),
        app_id: Set(new_device.app_id.to_string()),
        entitlement_id: Set(new_device.entitlement_id.to_string()),
        factor_hashes_json: Set(factor_hashes_json),
        device_label: Set(new_device.device_label.clone()),
        status: Set(new_device.status.as_str().to_owned()),
        first_seen_at_ms: Set(new_device.first_seen_at_ms),
        last_seen_at_ms: Set(new_device.last_seen_at_ms),
        last_ip: Set(new_device.last_ip.clone()),
    })
    .exec(txn)
    .await
    .map_err(RedeemError::Db)?;

    // 6) Kick all online sessions bound to the old device.
    let session_rows = Sessions::find()
        .filter(SessionColumn::WorkspaceId.eq(workspace_id.clone()))
        .filter(SessionColumn::AppId.eq(app_id.clone()))
        .filter(SessionColumn::EntitlementId.eq(entitlement_id.clone()))
        .filter(SessionColumn::DeviceId.eq(req.old_device_id.to_string()))
        .filter(SessionColumn::State.eq(SessionState::Online.as_str()))
        .order_by_asc(SessionColumn::Id)
        .all(txn)
        .await
        .map_err(RedeemError::Db)?;
    let mut kicked_session_ids = Vec::with_capacity(session_rows.len());
    for row in session_rows {
        kicked_session_ids.push(active_session_from_model(row)?.id);
    }
    if !kicked_session_ids.is_empty() {
        let kicked_id_strings: Vec<String> =
            kicked_session_ids.iter().map(ToString::to_string).collect();
        Sessions::update_many()
            .col_expr(
                SessionColumn::State,
                Expr::value(SessionState::Kicked.as_str().to_owned()),
            )
            .filter(SessionColumn::Id.is_in(kicked_id_strings))
            .filter(SessionColumn::WorkspaceId.eq(workspace_id))
            .filter(SessionColumn::AppId.eq(app_id))
            .filter(SessionColumn::EntitlementId.eq(entitlement_id))
            .filter(SessionColumn::State.eq(SessionState::Online.as_str()))
            .exec(txn)
            .await
            .map_err(RedeemError::Db)?;
    }

    Ok(ApplyRebindResult {
        unbind_used_count: entitlement.unbind_used_count,
        entitlement,
        unbound_device_id: req.old_device_id,
        new_device,
        kicked_session_ids,
    })
}

impl SeaOrmStore {
    async fn diagnose_redemption_conflict(
        &self,
        request: &RedeemLicenseKeyRequest,
    ) -> DomainResult<RedeemLicenseKeyResult> {
        let row = LicenseKeys::find_by_id(request.license_key_id.to_string())
            .filter(LicenseKeyColumn::WorkspaceId.eq(request.workspace_id.to_string()))
            .filter(LicenseKeyColumn::AppId.eq(request.app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        match row {
            None => Err(DomainError::NotFound {
                entity: "license_key",
            }),
            Some(row) => {
                let status = decode_enum(
                    &row.status,
                    LicenseKeyStatus::from_db_str,
                    "license_keys.status",
                )?;
                if status == LicenseKeyStatus::Redeemed {
                    Err(DomainError::LicenseKeyAlreadyRedeemed)
                } else {
                    Err(DomainError::LicenseKeyNotRedeemable { status })
                }
            }
        }
    }
}

async fn sleep_backoff(attempt: usize, started: Instant) {
    let shift = u32::try_from(attempt.min(4)).unwrap_or(4);
    let base_ms = 1_u64 << shift;
    let jitter = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos() % 5));
    let delay = Duration::from_millis(base_ms + jitter);
    let remaining = REDEEM_RETRY_BUDGET.saturating_sub(started.elapsed());
    tokio::time::sleep(delay.min(remaining)).await;
}
