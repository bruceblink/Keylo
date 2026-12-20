use crate::handlers::{admin_business_audit_logs, admin_monitoring_summary};
use crate::state::AppState;
use axum::routing::get;
use axum::Router;

/// Administrator monitoring and business-audit read routes.
pub fn monitoring_admin_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/admin/monitoring/audit-logs",
            get(admin_business_audit_logs),
        )
        .route(
            "/v1/admin/monitoring/summary",
            get(admin_monitoring_summary),
        )
}
