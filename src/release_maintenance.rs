//! 临时维护模式在所有 HTTP 路由之前检查请求。开关只在服务启动时读取。
use axum::{
    extract::Request,
    http::{header, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    Router,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaintenanceMode(bool);

impl MaintenanceMode {
    pub fn from_setting(value: Option<&str>) -> Result<Self, anyhow::Error> {
        match value {
            None | Some("false") => Ok(Self(false)),
            Some("true") => Ok(Self(true)),
            Some(_) => anyhow::bail!("KEYLO_MAINTENANCE_MODE must be true or false"),
        }
    }

    pub fn from_env() -> Result<Self, anyhow::Error> {
        match std::env::var("KEYLO_MAINTENANCE_MODE") {
            Ok(value) => Self::from_setting(Some(&value)),
            Err(std::env::VarError::NotPresent) => Self::from_setting(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                anyhow::bail!("KEYLO_MAINTENANCE_MODE must be valid UTF-8")
            }
        }
    }

    pub fn is_enabled(self) -> bool {
        self.0
    }

    /// 关闭时直接返回原路由，避免改变正常响应和中间件顺序。
    pub fn wrap(self, router: Router) -> Router {
        if self.0 {
            router.layer(middleware::from_fn(maintenance_guard))
        } else {
            router
        }
    }
}

async fn maintenance_guard(request: Request, next: Next) -> Response {
    let uri = request.uri();
    let probe = request.method() == Method::GET
        && !request.headers().contains_key(header::UPGRADE)
        && uri.query().is_none()
        && matches!(uri.path(), "/healthz" | "/readyz" | "/api/v1/bootstrap");
    if probe {
        return next.run(request).await;
    }
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::RETRY_AFTER, "120"),
        ],
        "Service temporarily unavailable",
    )
        .into_response()
}
