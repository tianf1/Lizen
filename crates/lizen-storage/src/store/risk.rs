//! `RiskRepo` implementation: quota-guarded rule creation, partial rule
//! updates, rule deletion, and append-only risk event queries.

use async_trait::async_trait;
use lizen_domain::{
    now_ms, CreateRiskRule, DomainError, DomainResult, NewRiskEvent, RiskEvent, RiskEventQuery,
    RiskRepo, RiskRule, RiskRuleType, UpdateRiskRule,
};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ActiveValue::Set, ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, PaginatorTrait,
    QueryFilter, QueryOrder, QuerySelect, TransactionTrait,
};
use uuid::Uuid;

use crate::entities::applications::{Column as ApplicationColumn, Entity as Applications};
use crate::entities::risk_events::{
    ActiveModel as RiskEventActiveModel, Column as RiskEventColumn, Entity as RiskEvents,
};
use crate::entities::risk_rules::{
    ActiveModel as RiskRuleActiveModel, Column as RiskRuleColumn, Entity as RiskRules,
};

use super::convert::{risk_event_from_model, risk_rule_from_model};
use super::{storage_err, SeaOrmStore};

fn validate_rule_name(name: &str) -> DomainResult<String> {
    let trimmed = name.trim();
    let length = trimmed.chars().count();
    if !(1..=128).contains(&length) {
        return Err(DomainError::InvalidInput(
            "risk rule name must be 1..=128 characters".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_rule_type_match(
    rule_type: RiskRuleType,
    threshold: &lizen_domain::RiskThreshold,
) -> DomainResult<()> {
    if threshold.rule_type() != rule_type {
        return Err(DomainError::InvalidInput(format!(
            "threshold does not match rule_type {}",
            rule_type.as_str()
        )));
    }
    threshold.validate()
}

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
impl RiskRepo for SeaOrmStore {
    async fn create_risk_rule(
        &self,
        input: &CreateRiskRule,
        max_rules: u64,
    ) -> DomainResult<RiskRule> {
        let name = validate_rule_name(&input.name)?;
        validate_rule_type_match(input.rule_type, &input.threshold)?;
        let threshold_json = input.threshold.to_json_string()?;
        let workspace_id = input.workspace_id.to_string();
        let app_id = input.app_id.to_string();
        let txn = self.database().begin().await.map_err(storage_err)?;

        // Serialize rule quota checks per application on PostgreSQL/MySQL by
        // locking the parent application row. SQLite ignores FOR UPDATE; its
        // single-writer transaction provides equivalent serialization.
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

        let existing_count = RiskRules::find()
            .filter(RiskRuleColumn::WorkspaceId.eq(workspace_id.clone()))
            .filter(RiskRuleColumn::AppId.eq(app_id.clone()))
            .count(&txn)
            .await
            .map_err(storage_err)?;
        if existing_count >= max_rules {
            return Err(DomainError::RiskRuleLimitExceeded { max_rules });
        }

        let timestamp = now_ms();
        let rule = RiskRule {
            id: Uuid::now_v7(),
            workspace_id: input.workspace_id,
            app_id: input.app_id,
            name,
            rule_type: input.rule_type,
            threshold: input.threshold.clone(),
            action: input.action,
            enabled: input.enabled,
            created_at_ms: timestamp,
            updated_at_ms: timestamp,
        };
        let active = RiskRuleActiveModel {
            id: Set(rule.id.to_string()),
            workspace_id: Set(workspace_id),
            app_id: Set(app_id),
            name: Set(rule.name.clone()),
            rule_type: Set(rule.rule_type.as_str().to_owned()),
            threshold_json: Set(threshold_json),
            action: Set(rule.action.as_str().to_owned()),
            enabled: Set(rule.enabled),
            created_at_ms: Set(rule.created_at_ms),
            updated_at_ms: Set(rule.updated_at_ms),
        };
        RiskRules::insert(active)
            .exec(&txn)
            .await
            .map_err(storage_err)?;
        txn.commit().await.map_err(storage_err)?;
        Ok(rule)
    }

    async fn get_risk_rule(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        rule_id: Uuid,
    ) -> DomainResult<Option<RiskRule>> {
        let row = RiskRules::find()
            .filter(RiskRuleColumn::Id.eq(rule_id.to_string()))
            .filter(RiskRuleColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(RiskRuleColumn::AppId.eq(app_id.to_string()))
            .one(self.database())
            .await
            .map_err(storage_err)?;
        row.map(risk_rule_from_model).transpose()
    }

    async fn list_risk_rules(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
    ) -> DomainResult<Vec<RiskRule>> {
        let rows = RiskRules::find()
            .filter(RiskRuleColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(RiskRuleColumn::AppId.eq(app_id.to_string()))
            .order_by_asc(RiskRuleColumn::CreatedAtMs)
            .order_by_asc(RiskRuleColumn::Id)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(risk_rule_from_model).collect()
    }

    async fn list_enabled_risk_rules_by_type(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        rule_type: RiskRuleType,
    ) -> DomainResult<Vec<RiskRule>> {
        let rows = RiskRules::find()
            .filter(RiskRuleColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(RiskRuleColumn::AppId.eq(app_id.to_string()))
            .filter(RiskRuleColumn::RuleType.eq(rule_type.as_str()))
            .filter(RiskRuleColumn::Enabled.eq(true))
            .order_by_asc(RiskRuleColumn::CreatedAtMs)
            .order_by_asc(RiskRuleColumn::Id)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(risk_rule_from_model).collect()
    }

    async fn update_risk_rule(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        rule_id: Uuid,
        update: &UpdateRiskRule,
    ) -> DomainResult<RiskRule> {
        let txn = self.database().begin().await.map_err(storage_err)?;
        let mut select = RiskRules::find()
            .filter(RiskRuleColumn::Id.eq(rule_id.to_string()))
            .filter(RiskRuleColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(RiskRuleColumn::AppId.eq(app_id.to_string()));
        if txn.get_database_backend() != DbBackend::Sqlite {
            select = select.lock_exclusive();
        }
        let existing_row =
            select
                .one(&txn)
                .await
                .map_err(storage_err)?
                .ok_or(DomainError::NotFound {
                    entity: "risk_rule",
                })?;
        let existing = risk_rule_from_model(existing_row)?;
        let name = match update.name.as_deref() {
            Some(name) => validate_rule_name(name)?,
            None => existing.name.clone(),
        };
        let threshold = match &update.threshold {
            Some(threshold) => {
                validate_rule_type_match(existing.rule_type, threshold)?;
                threshold.clone()
            }
            None => existing.threshold.clone(),
        };
        let threshold_json = threshold.to_json_string()?;
        let action = update.action.unwrap_or(existing.action);
        let enabled = update.enabled.unwrap_or(existing.enabled);
        let updated_at_ms = now_ms();

        let result = RiskRules::update_many()
            .col_expr(RiskRuleColumn::Name, Expr::value(name.clone()))
            .col_expr(RiskRuleColumn::ThresholdJson, Expr::value(threshold_json))
            .col_expr(
                RiskRuleColumn::Action,
                Expr::value(action.as_str().to_owned()),
            )
            .col_expr(RiskRuleColumn::Enabled, Expr::value(enabled))
            .col_expr(RiskRuleColumn::UpdatedAtMs, Expr::value(updated_at_ms))
            .filter(RiskRuleColumn::Id.eq(rule_id.to_string()))
            .filter(RiskRuleColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(RiskRuleColumn::AppId.eq(app_id.to_string()))
            .exec(&txn)
            .await
            .map_err(storage_err)?;
        if result.rows_affected == 0 {
            return Err(DomainError::NotFound {
                entity: "risk_rule",
            });
        }
        txn.commit().await.map_err(storage_err)?;
        Ok(RiskRule {
            id: existing.id,
            workspace_id: existing.workspace_id,
            app_id: existing.app_id,
            name,
            rule_type: existing.rule_type,
            threshold,
            action,
            enabled,
            created_at_ms: existing.created_at_ms,
            updated_at_ms,
        })
    }

    async fn delete_risk_rule(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        rule_id: Uuid,
    ) -> DomainResult<bool> {
        let result = RiskRules::delete_many()
            .filter(RiskRuleColumn::Id.eq(rule_id.to_string()))
            .filter(RiskRuleColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(RiskRuleColumn::AppId.eq(app_id.to_string()))
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        Ok(result.rows_affected > 0)
    }

    async fn append_risk_event(&self, event: &NewRiskEvent) -> DomainResult<RiskEvent> {
        if event.summary.is_empty() || event.summary.chars().count() > 256 {
            return Err(DomainError::InvalidInput(
                "risk event summary must be 1..=256 characters".to_owned(),
            ));
        }
        if event
            .region
            .as_deref()
            .is_some_and(|region| region.chars().count() > 64)
        {
            return Err(DomainError::InvalidInput(
                "risk event region must be at most 64 characters".to_owned(),
            ));
        }
        if event
            .client_ip
            .as_deref()
            .is_some_and(|ip| ip.chars().count() > 64)
        {
            return Err(DomainError::InvalidInput(
                "risk event client_ip must be at most 64 characters".to_owned(),
            ));
        }
        serde_json::from_str::<serde_json::Value>(&event.evidence_json).map_err(|_| {
            DomainError::InvalidInput("risk event evidence_json must be valid JSON".to_owned())
        })?;
        ensure_application_in_workspace(self, event.workspace_id, event.app_id).await?;
        if let Some(rule_id) = event.rule_id {
            let rule = RiskRules::find()
                .filter(RiskRuleColumn::Id.eq(rule_id.to_string()))
                .filter(RiskRuleColumn::WorkspaceId.eq(event.workspace_id.to_string()))
                .filter(RiskRuleColumn::AppId.eq(event.app_id.to_string()))
                .one(self.database())
                .await
                .map_err(storage_err)?;
            if rule.is_none() {
                return Err(DomainError::NotFound {
                    entity: "risk_rule",
                });
            }
        }
        let saved = RiskEvent {
            id: Uuid::now_v7(),
            workspace_id: event.workspace_id,
            app_id: event.app_id,
            rule_id: event.rule_id,
            rule_type: event.rule_type,
            action_taken: event.action_taken,
            subject_id: event.subject_id,
            entitlement_id: event.entitlement_id,
            client_ip: event.client_ip.clone(),
            region: event.region.clone(),
            summary: event.summary.clone(),
            evidence_json: event.evidence_json.clone(),
            created_at_ms: event.created_at_ms,
        };
        let active = RiskEventActiveModel {
            id: Set(saved.id.to_string()),
            workspace_id: Set(saved.workspace_id.to_string()),
            app_id: Set(saved.app_id.to_string()),
            rule_id: Set(saved.rule_id.map(|id| id.to_string())),
            rule_type: Set(saved.rule_type.as_str().to_owned()),
            action_taken: Set(saved.action_taken.as_str().to_owned()),
            subject_id: Set(saved.subject_id.map(|id| id.to_string())),
            entitlement_id: Set(saved.entitlement_id.map(|id| id.to_string())),
            client_ip: Set(saved.client_ip.clone()),
            region: Set(saved.region.clone()),
            summary: Set(saved.summary.clone()),
            evidence_json: Set(saved.evidence_json.clone()),
            created_at_ms: Set(saved.created_at_ms),
        };
        RiskEvents::insert(active)
            .exec(self.database())
            .await
            .map_err(storage_err)?;
        Ok(saved)
    }

    async fn list_risk_events(
        &self,
        workspace_id: Uuid,
        app_id: Uuid,
        query: &RiskEventQuery,
    ) -> DomainResult<Vec<RiskEvent>> {
        let mut select = RiskEvents::find()
            .filter(RiskEventColumn::WorkspaceId.eq(workspace_id.to_string()))
            .filter(RiskEventColumn::AppId.eq(app_id.to_string()));
        if let Some(rule_type) = query.rule_type {
            select = select.filter(RiskEventColumn::RuleType.eq(rule_type.as_str()));
        }
        if let Some(action) = query.action {
            select = select.filter(RiskEventColumn::ActionTaken.eq(action.as_str()));
        }
        if let Some(subject_id) = query.subject_id {
            select = select.filter(RiskEventColumn::SubjectId.eq(subject_id.to_string()));
        }
        let rows = select
            .order_by_desc(RiskEventColumn::CreatedAtMs)
            .order_by_desc(RiskEventColumn::Id)
            .limit(query.limit)
            .offset(query.offset)
            .all(self.database())
            .await
            .map_err(storage_err)?;
        rows.into_iter().map(risk_event_from_model).collect()
    }
}
