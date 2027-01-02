//! Authenticated Admin REST handlers for risk rules and append-only risk
//! events.

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::Json;
use lizen_domain::{
    CreateRiskRule, DomainError, RiskAction, RiskEvent, RiskEventQuery, RiskRule, RiskRuleType,
    RiskThreshold, UpdateRiskRule, DEFAULT_RISK_EVENT_LIMIT, RISK_RULES_MAX_PER_APP,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::admin::ensure_app;
use crate::auth::AdminContext;
use crate::error::ApiError;
use crate::extract::{client_ip, ApiJson, ApiPath, ApiQuery};
use crate::state::AppState;

const MAX_RISK_EVENTS_LIMIT: u64 = 200;

const fn default_true() -> bool {
    true
}

fn invalid_input(message: impl Into<String>) -> ApiError {
    ApiError::bad_request("INVALID_INPUT", message)
}

fn domain_error(error: &DomainError) -> ApiError {
    ApiError::from_domain(error)
}

fn validate_rule_name(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    let length = trimmed.chars().count();
    if !(1..=128).contains(&length) {
        return Err(invalid_input(
            "name must be 1..=128 characters after trimming",
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(invalid_input("name must not contain control characters"));
    }
    Ok(trimmed.to_owned())
}

fn parse_rule_type(raw: &str) -> Result<RiskRuleType, ApiError> {
    RiskRuleType::from_db(raw.trim()).ok_or_else(|| invalid_input("unknown risk rule_type"))
}

fn parse_action(raw: &str) -> Result<RiskAction, ApiError> {
    RiskAction::from_db(raw.trim()).ok_or_else(|| invalid_input("unknown risk action"))
}

/// Admin DTO for a risk rule.
#[derive(Debug, Clone, Serialize)]
pub struct RiskRuleDto {
    /// Primary key.
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Rule name.
    pub name: String,
    /// Rule type.
    pub rule_type: RiskRuleType,
    /// Validated threshold object.
    pub threshold: RiskThreshold,
    /// Enforcement action.
    pub action: RiskAction,
    /// Whether the rule is enabled.
    pub enabled: bool,
    /// Creation timestamp.
    pub created_at_ms: i64,
    /// Last update timestamp.
    pub updated_at_ms: i64,
}

impl RiskRuleDto {
    fn from_rule(rule: &RiskRule) -> Self {
        Self {
            id: rule.id,
            workspace_id: rule.workspace_id,
            app_id: rule.app_id,
            name: rule.name.clone(),
            rule_type: rule.rule_type,
            threshold: rule.threshold.clone(),
            action: rule.action,
            enabled: rule.enabled,
            created_at_ms: rule.created_at_ms,
            updated_at_ms: rule.updated_at_ms,
        }
    }
}

/// Admin DTO for a risk event with `evidence` decoded into a JSON object.
#[derive(Debug, Clone, Serialize)]
pub struct RiskEventDto {
    /// Primary key.
    pub id: Uuid,
    /// Owning workspace.
    pub workspace_id: Uuid,
    /// Owning application.
    pub app_id: Uuid,
    /// Rule that triggered (`null` after rule deletion).
    pub rule_id: Option<Uuid>,
    /// Rule type captured at trigger time.
    pub rule_type: RiskRuleType,
    /// Recorded action.
    pub action_taken: RiskAction,
    /// Subject involved.
    pub subject_id: Option<Uuid>,
    /// Entitlement involved.
    pub entitlement_id: Option<Uuid>,
    /// Observed client IP.
    pub client_ip: Option<String>,
    /// Normalized region label.
    pub region: Option<String>,
    /// Short summary.
    pub summary: String,
    /// Structured evidence JSON object (never a double-escaped string).
    pub evidence: Value,
    /// Trigger timestamp.
    pub created_at_ms: i64,
}

impl RiskEventDto {
    fn from_event(event: &RiskEvent) -> Self {
        let evidence = serde_json::from_str::<Value>(&event.evidence_json).unwrap_or(Value::Null);
        Self {
            id: event.id,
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
            evidence,
            created_at_ms: event.created_at_ms,
        }
    }
}

/// Request body for `POST /api/v1/admin/apps/{app_id}/risk-rules`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateRiskRuleRequest {
    /// Rule name (`1..=128` characters after trimming).
    pub name: String,
    /// Rule discriminator string.
    pub rule_type: String,
    /// Threshold object matching `rule_type`.
    pub threshold: Value,
    /// Action string (`alert` | `freeze` | `ban`).
    pub action: String,
    /// Whether the rule starts enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Request body for `PATCH /api/v1/admin/apps/{app_id}/risk-rules/{rule_id}`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct UpdateRiskRuleRequest {
    /// Replacement name.
    #[serde(default)]
    pub name: Option<String>,
    /// Replacement threshold object.
    #[serde(default)]
    pub threshold: Option<Value>,
    /// Replacement action string.
    #[serde(default)]
    pub action: Option<String>,
    /// Replacement enabled flag.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Explicitly rejected: `rule_type` is immutable after creation.
    #[serde(default)]
    pub rule_type: Option<Value>,
}

/// Query parameters for `GET /api/v1/admin/apps/{app_id}/risk-events`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RiskEventsQuery {
    /// Optional rule type filter.
    #[serde(default)]
    pub rule_type: Option<String>,
    /// Optional action filter.
    #[serde(default)]
    pub action: Option<String>,
    /// Optional subject UUID filter.
    #[serde(default)]
    pub subject_id: Option<String>,
    /// Page size (`1..=200`, default `50`).
    #[serde(default)]
    pub limit: Option<u64>,
    /// Row offset (default `0`).
    #[serde(default)]
    pub offset: Option<u64>,
}

/// `GET /api/v1/admin/apps/{app_id}/risk-rules`.
pub async fn list_risk_rules(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiPath((app_id,)): ApiPath<(Uuid,)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    ensure_app(&state, workspace_id, app_id).await?;
    let rules = state
        .risk_repo
        .list_risk_rules(workspace_id, app_id)
        .await
        .map_err(|error| domain_error(&error))?;
    let items: Vec<RiskRuleDto> = rules.iter().map(RiskRuleDto::from_rule).collect();
    Ok(Json(json!({
        "rules": items,
        "max_rules": RISK_RULES_MAX_PER_APP,
        "geoip_loaded": state.geoip.is_loaded(),
    })))
}

/// `POST /api/v1/admin/apps/{app_id}/risk-rules`.
pub async fn create_risk_rule(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id,)): ApiPath<(Uuid,)>,
    ApiJson(request): ApiJson<CreateRiskRuleRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    ensure_app(&state, workspace_id, app_id).await?;
    let name = validate_rule_name(&request.name)?;
    let rule_type = parse_rule_type(&request.rule_type)?;
    let action = parse_action(&request.action)?;
    let threshold = RiskThreshold::from_json_for(rule_type, &request.threshold)
        .map_err(|error| invalid_input(error.to_string()))?;
    let rule = state
        .risk_repo
        .create_risk_rule(
            &CreateRiskRule {
                workspace_id,
                app_id,
                name,
                rule_type,
                threshold,
                action,
                enabled: request.enabled,
            },
            RISK_RULES_MAX_PER_APP,
        )
        .await
        .map_err(|error| domain_error(&error))?;
    state
        .append_admin_audit(
            workspace_id,
            Some(app_id),
            admin.admin.id,
            "risk_rule.created",
            &ip,
            Some(json!({
                "rule_id": rule.id,
                "rule_type": rule.rule_type.as_str(),
                "action": rule.action.as_str(),
                "enabled": rule.enabled,
                "name": rule.name,
            })),
        )
        .await?;
    Ok(Json(json!({"rule": RiskRuleDto::from_rule(&rule)})))
}

/// `PATCH /api/v1/admin/apps/{app_id}/risk-rules/{rule_id}`.
#[allow(clippy::too_many_lines)]
pub async fn update_risk_rule(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id, rule_id)): ApiPath<(Uuid, Uuid)>,
    ApiJson(request): ApiJson<UpdateRiskRuleRequest>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    ensure_app(&state, workspace_id, app_id).await?;
    if request.rule_type.is_some() {
        return Err(invalid_input("rule_type cannot be modified"));
    }
    let existing = state
        .risk_repo
        .get_risk_rule(workspace_id, app_id, rule_id)
        .await
        .map_err(|error| domain_error(&error))?
        .ok_or_else(|| ApiError::not_found("risk rule not found"))?;
    let name = match request.name.as_deref() {
        Some(raw) => Some(validate_rule_name(raw)?),
        None => None,
    };
    let threshold = match request.threshold.as_ref() {
        Some(value) => Some(
            RiskThreshold::from_json_for(existing.rule_type, value)
                .map_err(|error| invalid_input(error.to_string()))?,
        ),
        None => None,
    };
    let action = match request.action.as_deref() {
        Some(raw) => Some(parse_action(raw)?),
        None => None,
    };
    let update = UpdateRiskRule {
        name,
        threshold,
        action,
        enabled: request.enabled,
    };
    let name_updated = update.name.is_some();
    let threshold_updated = update.threshold.is_some();
    let action_updated = update.action.is_some();
    let rule = state
        .risk_repo
        .update_risk_rule(workspace_id, app_id, rule_id, &update)
        .await
        .map_err(|error| domain_error(&error))?;
    state
        .append_admin_audit(
            workspace_id,
            Some(app_id),
            admin.admin.id,
            "risk_rule.updated",
            &ip,
            Some(json!({
                "rule_id": rule.id,
                "name_updated": name_updated,
                "threshold_updated": threshold_updated,
                "action_updated": action_updated,
                "enabled": rule.enabled,
            })),
        )
        .await?;
    Ok(Json(json!({"rule": RiskRuleDto::from_rule(&rule)})))
}

/// `DELETE /api/v1/admin/apps/{app_id}/risk-rules/{rule_id}`.
pub async fn delete_risk_rule(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    ApiPath((app_id, rule_id)): ApiPath<(Uuid, Uuid)>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    let ip = client_ip(&state.config, &headers, peer);
    ensure_app(&state, workspace_id, app_id).await?;
    let deleted = state
        .risk_repo
        .delete_risk_rule(workspace_id, app_id, rule_id)
        .await
        .map_err(|error| domain_error(&error))?;
    if !deleted {
        return Err(ApiError::not_found("risk rule not found"));
    }
    state
        .append_admin_audit(
            workspace_id,
            Some(app_id),
            admin.admin.id,
            "risk_rule.deleted",
            &ip,
            Some(json!({"rule_id": rule_id})),
        )
        .await?;
    Ok(Json(json!({"deleted": true})))
}

/// `GET /api/v1/admin/apps/{app_id}/risk-events`.
pub async fn list_risk_events(
    State(state): State<Arc<AppState>>,
    admin: AdminContext,
    ApiPath((app_id,)): ApiPath<(Uuid,)>,
    ApiQuery(query): ApiQuery<RiskEventsQuery>,
) -> Result<Json<Value>, ApiError> {
    let workspace_id = admin.require_workspace()?;
    ensure_app(&state, workspace_id, app_id).await?;
    let rule_type = match query.rule_type.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(parse_rule_type(raw)?),
        _ => None,
    };
    let action = match query.action.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(parse_action(raw)?),
        _ => None,
    };
    let subject_id = match query.subject_id.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(
            Uuid::parse_str(raw).map_err(|_| invalid_input("subject_id must be a valid UUID"))?,
        ),
        _ => None,
    };
    let limit = query
        .limit
        .unwrap_or(DEFAULT_RISK_EVENT_LIMIT)
        .clamp(1, MAX_RISK_EVENTS_LIMIT);
    let offset = query.offset.unwrap_or(0);
    let events = state
        .risk_repo
        .list_risk_events(
            workspace_id,
            app_id,
            &RiskEventQuery {
                rule_type,
                action,
                subject_id,
                limit,
                offset,
            },
        )
        .await
        .map_err(|error| domain_error(&error))?;
    let items: Vec<RiskEventDto> = events.iter().map(RiskEventDto::from_event).collect();
    Ok(Json(json!({
        "events": items,
        "limit": limit,
        "offset": offset,
    })))
}
