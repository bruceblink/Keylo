//! Organization approval workflows and requests. Callers authorize the scope first.

use super::{
    announcement_input::AnnouncementStatus,
    organization_pagination::{Page, PageResult},
    sessions,
};
use anyhow::Result;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{FromRow, Postgres, Transaction};

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(type_name = "text", rename_all = "snake_case")]
pub(super) enum ApprovalKind {
    AnnouncementPublish,
    AnnouncementArchive,
}

impl ApprovalKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::AnnouncementPublish => "announcement_publish",
            Self::AnnouncementArchive => "announcement_archive",
        }
    }

    pub fn workflow_key(self) -> &'static str {
        match self {
            Self::AnnouncementPublish => "announcement-publication",
            Self::AnnouncementArchive => "announcement-archival",
        }
    }

    pub fn target_status(self) -> AnnouncementStatus {
        match self {
            Self::AnnouncementPublish => AnnouncementStatus::Published,
            Self::AnnouncementArchive => AnnouncementStatus::Archived,
        }
    }

    pub fn permits(self, status: &str) -> bool {
        AnnouncementStatus::parse(status).is_some_and(|state| state.permits(self.target_status()))
    }

    pub fn announcement_action(self) -> &'static str {
        match self {
            Self::AnnouncementPublish => "announcement.publish",
            Self::AnnouncementArchive => "announcement.archive",
        }
    }
}

#[derive(Clone, Serialize)]
pub(super) struct WorkflowDraft {
    pub reviewer_member_id: String,
}

#[derive(Clone, Serialize, FromRow)]
pub(super) struct WorkflowVersion {
    pub version: i64,
    pub reviewer_member_id: String,
}

#[derive(Serialize)]
pub(super) struct WorkflowView {
    pub revision: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub draft: Option<WorkflowDraft>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active: Option<WorkflowVersion>,
}

#[derive(FromRow)]
struct WorkflowRecord {
    revision: i64,
    draft_reviewer: Option<String>,
    active_version: Option<i64>,
    active_reviewer: Option<String>,
}

pub(super) async fn workflow(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    kind: ApprovalKind,
) -> Result<WorkflowView> {
    let row: Option<WorkflowRecord> = sqlx::query_as(
        "SELECT w.revision, w.draft_reviewer, w.active_version, v.reviewer_member_id AS active_reviewer
         FROM console_approval_workflows w LEFT JOIN console_approval_workflow_versions v
           ON v.tenant_id = w.tenant_id AND v.organization_id = w.organization_id AND v.kind = w.kind AND v.version = w.active_version
         WHERE w.tenant_id = current_setting('keylo.tenant_id') AND w.organization_id = $1 AND w.kind = $2",
    )
    .bind(org)
    .bind(kind.as_str())
    .fetch_optional(&mut **tx)
    .await?;
    Ok(match row {
        None => WorkflowView {
            revision: 0,
            draft: None,
            active: None,
        },
        Some(row) => WorkflowView {
            revision: row.revision,
            draft: row
                .draft_reviewer
                .map(|reviewer_member_id| WorkflowDraft { reviewer_member_id }),
            active: row.active_version.zip(row.active_reviewer).map(
                |(version, reviewer_member_id)| WorkflowVersion {
                    version,
                    reviewer_member_id,
                },
            ),
        },
    })
}

pub(super) async fn active(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    kind: ApprovalKind,
) -> Result<Option<WorkflowVersion>> {
    Ok(sqlx::query_as(
        "SELECT v.version, v.reviewer_member_id FROM console_approval_workflows w
         JOIN console_approval_workflow_versions v ON v.tenant_id = w.tenant_id
           AND v.organization_id = w.organization_id AND v.kind = w.kind AND v.version = w.active_version
         WHERE w.tenant_id = current_setting('keylo.tenant_id') AND w.organization_id = $1 AND w.kind = $2",
    )
    .bind(org)
    .bind(kind.as_str())
    .fetch_optional(&mut **tx)
    .await?)
}

fn strong_etag(value: impl Serialize) -> String {
    let bytes = serde_json::to_vec(&value).expect("approval identity serializes");
    format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
}

pub(super) fn workflow_etag(org: &str, kind: ApprovalKind, revision: i64) -> String {
    strong_etag((kind.workflow_key(), org, revision))
}

/// The caller holds the organization write lock for all workflow changes.
pub(super) async fn save_draft(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    kind: ApprovalKind,
    reviewer: &str,
) -> Result<WorkflowView> {
    sqlx::query(
        "INSERT INTO console_approval_workflows (tenant_id, organization_id, kind, revision, draft_reviewer)
         VALUES (current_setting('keylo.tenant_id'), $1, $2, 1, $3)
         ON CONFLICT (tenant_id, organization_id, kind) DO UPDATE
         SET draft_reviewer = EXCLUDED.draft_reviewer, revision = console_approval_workflows.revision + 1",
    ).bind(org).bind(kind.as_str()).bind(reviewer).execute(&mut **tx).await?;
    workflow(tx, org, kind).await
}

pub(super) async fn publish_workflow(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    kind: ApprovalKind,
    reviewer: &str,
) -> Result<WorkflowView> {
    let version: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(version), 0) + 1 FROM console_approval_workflow_versions
         WHERE tenant_id = current_setting('keylo.tenant_id') AND organization_id = $1 AND kind = $2",
    )
    .bind(org)
    .bind(kind.as_str())
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO console_approval_workflow_versions (tenant_id, organization_id, kind, version, reviewer_member_id)
         VALUES (current_setting('keylo.tenant_id'), $1, $2, $3, $4)",
    ).bind(org).bind(kind.as_str()).bind(version).bind(reviewer).execute(&mut **tx).await?;
    sqlx::query(
        "UPDATE console_approval_workflows SET active_version = $3, revision = revision + 1
         WHERE tenant_id = current_setting('keylo.tenant_id') AND organization_id = $1 AND kind = $2",
    )
    .bind(org)
    .bind(kind.as_str())
    .bind(version)
    .execute(&mut **tx)
    .await?;
    workflow(tx, org, kind).await
}

pub(super) async fn deactivate_workflow(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    kind: ApprovalKind,
) -> Result<WorkflowView> {
    sqlx::query(
        "UPDATE console_approval_workflows SET active_version = NULL, revision = revision + 1
         WHERE tenant_id = current_setting('keylo.tenant_id') AND organization_id = $1 AND kind = $2",
    )
    .bind(org)
    .bind(kind.as_str())
    .execute(&mut **tx)
    .await?;
    workflow(tx, org, kind).await
}

pub(super) async fn member_id(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    principal: &str,
) -> Result<Option<String>> {
    Ok(sqlx::query_scalar(
        "SELECT m.principal_id FROM organization_memberships m
         JOIN organizations o ON o.id = m.organization_id JOIN tenants t ON t.id = o.tenant_id
         JOIN principals p ON p.id = m.principal_id AND p.principal_type = 'user'
         JOIN users a ON a.id = p.ref_id
         WHERE m.organization_id = $1 AND m.principal_id = $2 AND m.status = 'active'
           AND o.status = 'active' AND t.status = 'active' AND p.active AND a.active
           AND (a.user_class = 'internal_employee' OR (a.user_class = 'external_customer' AND o.kind = 'customer'))",
    ).bind(org).bind(principal).fetch_optional(&mut **tx).await?)
}

pub(super) async fn reviewer(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    member: &str,
) -> Result<bool> {
    let permissions = sessions::organization_permissions(tx, member, org).await?;
    Ok([
        "organization.approvals.review",
        "organization.announcements.read",
    ]
    .iter()
    .all(|permission| permissions.iter().any(|p| p == permission)))
}

#[derive(FromRow)]
pub(super) struct ApprovalRow {
    pub id: String,
    pub kind: ApprovalKind,
    pub workflow_version: i64,
    pub reviewer_member_id: String,
    pub requester_id: String,
    pub announcement_id: String,
    pub announcement_version: i64,
    pub snapshot: Value,
    pub state: String,
    pub execution_status: String,
    pub failure_code: Option<String>,
    pub decision_comment: Option<String>,
    pub revision: i64,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
}

#[derive(Serialize, FromRow)]
pub(super) struct ApprovalView {
    id: String,
    kind: ApprovalKind,
    status: String,
    execution_status: String,
    workflow_version: i64,
    reviewer_member_id: String,
    requester_id: String,
    announcement_id: String,
    revision: i64,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decided_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failure_code: Option<String>,
}

impl ApprovalRow {
    pub fn view(&self) -> ApprovalView {
        ApprovalView {
            id: self.id.clone(),
            kind: self.kind,
            status: self.state.clone(),
            execution_status: self.execution_status.clone(),
            workflow_version: self.workflow_version,
            reviewer_member_id: self.reviewer_member_id.clone(),
            requester_id: self.requester_id.clone(),
            announcement_id: self.announcement_id.clone(),
            revision: self.revision,
            created_at: self.created_at,
            expires_at: self.expires_at,
            decided_at: self.decided_at,
            failure_code: self.failure_code.clone(),
        }
    }
}

pub(super) fn etag(org: &str, row: &ApprovalRow) -> String {
    strong_etag(("approval", org, &row.id, row.revision))
}

const FIELDS: &str = "id, kind, workflow_version, reviewer_member_id, requester_id,
    announcement_id, announcement_version, snapshot, state, execution_status, failure_code, revision,
    created_at, expires_at, decided_at, decision_comment";

pub(super) async fn request(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    id: &str,
    lock: bool,
) -> Result<Option<ApprovalRow>> {
    let suffix = if lock { " FOR UPDATE" } else { "" };
    let query = format!("SELECT {FIELDS} FROM console_approval_requests
        WHERE tenant_id = current_setting('keylo.tenant_id') AND organization_id = $1 AND id = $2{suffix}");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(org)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?)
}

pub(super) async fn list(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    actor: &str,
    principal: &str,
    view: &str,
    page: Page,
) -> Result<PageResult<ApprovalView>> {
    let now: DateTime<Utc> = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&mut **tx)
        .await?;
    let predicate = "tenant_id = current_setting('keylo.tenant_id') AND organization_id = $1
        AND (($4 = 'requested' AND requester_id = $2) OR ($4 = 'assigned' AND reviewer_member_id = $3
            AND state = 'pending' AND expires_at > $5))";
    let query = format!(
        "SELECT id, kind, state AS status, execution_status,
        workflow_version, reviewer_member_id, requester_id, announcement_id, revision, created_at,
        expires_at, decided_at, failure_code FROM console_approval_requests WHERE {predicate}
        ORDER BY console_approval_requests.created_at DESC, id DESC LIMIT $6 OFFSET $7"
    );
    let items = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(org)
        .bind(actor)
        .bind(principal)
        .bind(view)
        .bind(now)
        .bind(i64::from(page.size))
        .bind(page.offset())
        .fetch_all(&mut **tx)
        .await?;
    let count = format!("SELECT count(*) FROM console_approval_requests WHERE {predicate}");
    let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count))
        .bind(org)
        .bind(actor)
        .bind(principal)
        .bind(view)
        .bind(now)
        .fetch_one(&mut **tx)
        .await?;
    Ok(PageResult {
        items,
        pagination: page.pagination(total as u64),
    })
}

pub(super) struct NewApproval<'a> {
    pub id: &'a str,
    pub organization: &'a str,
    pub kind: ApprovalKind,
    pub workflow_version: i64,
    pub reviewer_member_id: &'a str,
    pub requester_id: &'a str,
    pub requester_member_id: &'a str,
    pub announcement_id: &'a str,
    pub announcement_version: i64,
    pub snapshot: &'a Value,
    pub expires_at: Option<DateTime<Utc>>,
}

pub(super) async fn insert(
    tx: &mut Transaction<'_, Postgres>,
    input: NewApproval<'_>,
) -> Result<ApprovalRow> {
    let query = format!("INSERT INTO console_approval_requests
        (id, tenant_id, organization_id, kind, workflow_version, reviewer_member_id, requester_id,
         requester_member_id, announcement_id, announcement_version, snapshot, expires_at)
        VALUES ($1, current_setting('keylo.tenant_id'), $2, $3, $4, $5, $6, $7, $8, $9, $10,
          LEAST(clock_timestamp() + interval '24 hours', COALESCE($11::timestamptz, 'infinity'::timestamptz)))
        RETURNING {FIELDS}");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(input.id)
        .bind(input.organization)
        .bind(input.kind.as_str())
        .bind(input.workflow_version)
        .bind(input.reviewer_member_id)
        .bind(input.requester_id)
        .bind(input.requester_member_id)
        .bind(input.announcement_id)
        .bind(input.announcement_version)
        .bind(input.snapshot)
        .bind(input.expires_at)
        .fetch_one(&mut **tx)
        .await?)
}

pub(super) async fn expired(tx: &mut Transaction<'_, Postgres>, row: &ApprovalRow) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT clock_timestamp() >= $1")
        .bind(row.expires_at)
        .fetch_one(&mut **tx)
        .await?)
}

/// The caller locks the request and checks the allowed transition before updating it.
pub(super) async fn transition(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    row: &ApprovalRow,
    state: &str,
    execution_status: &str,
    failure_code: Option<&str>,
    decision_comment: Option<&str>,
) -> Result<Option<ApprovalRow>> {
    let query = format!("UPDATE console_approval_requests SET state = $4, execution_status = $5,
        failure_code = $6, decision_comment = COALESCE($7, decision_comment), revision = revision + 1,
        decided_at = CASE WHEN $4 <> 'pending' THEN COALESCE(decided_at, clock_timestamp()) ELSE NULL END,
        executed_at = CASE WHEN $5 <> 'not_started' THEN clock_timestamp() ELSE NULL END
        WHERE tenant_id = current_setting('keylo.tenant_id') AND organization_id = $1 AND id = $2 AND revision = $3
        RETURNING {FIELDS}");
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(org)
        .bind(&row.id)
        .bind(row.revision)
        .bind(state)
        .bind(execution_status)
        .bind(failure_code)
        .bind(decision_comment)
        .fetch_optional(&mut **tx)
        .await?)
}

pub(super) async fn in_flight(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    kind: ApprovalKind,
    announcement: &str,
    version: i64,
) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM console_approval_requests
         WHERE tenant_id = current_setting('keylo.tenant_id') AND organization_id = $1
           AND kind = $2 AND announcement_id = $3 AND announcement_version = $4 AND expires_at > clock_timestamp()
           AND (state = 'pending' OR (state = 'approved' AND execution_status = 'not_started')))",
    )
    .bind(org)
    .bind(kind.as_str())
    .bind(announcement)
    .bind(version)
    .fetch_one(&mut **tx)
    .await?)
}

pub(super) async fn requires_approval(
    tx: &mut Transaction<'_, Postgres>,
    org: &str,
    kind: ApprovalKind,
    announcement: &str,
    version: i64,
) -> Result<bool> {
    Ok(active(tx, org, kind).await?.is_some()
        || in_flight(tx, org, kind, announcement, version).await?)
}
