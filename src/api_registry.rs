//! API 路由注册表。
//!
//! 本模块只加载和校验接口描述。它不参与 Axum 路由构造，也不执行授权检查。

use serde::Deserialize;
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::{Component, Path};

const CANDIDATE_REGISTRY_JSON: &str =
    include_str!("../docs/design/fixtures/K4_API_ROUTE_REGISTRY_CANDIDATE.json");

/// 接口登记的访问类型。该枚举描述所需的检查类别，不授予访问权限。
#[derive(Debug, Clone, Copy, Deserialize, Eq, Hash, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AccessType {
    Public,
    Authenticated,
    User,
    /// mTLS workload identity boundary; transport verification and business
    /// authorization remain separate concerns.
    Machine,
    Admin,
    PlatformAdmin,
    Service,
    CustomerSupport,
    Setup,
}

impl AccessType {
    /// 候选登记表允许的全部访问类型。
    pub const ALL: [Self; 9] = [
        Self::Public,
        Self::Authenticated,
        Self::User,
        Self::Machine,
        Self::Admin,
        Self::PlatformAdmin,
        Self::Service,
        Self::CustomerSupport,
        Self::Setup,
    ];

    /// 返回稳定的 JSON 标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Authenticated => "authenticated",
            Self::User => "user",
            Self::Machine => "machine",
            Self::Admin => "admin",
            Self::PlatformAdmin => "platform_admin",
            Self::Service => "service",
            Self::CustomerSupport => "customer_support",
            Self::Setup => "setup",
        }
    }
}

/// 接口使用的组织范围。它描述处理器需要的组织上下文，不执行组织检查。
#[derive(Debug, Clone, Copy, Deserialize, Eq, Hash, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum OrganizationScope {
    None,
    Active,
    PathResource,
}

impl OrganizationScope {
    /// 候选登记表允许的全部组织范围。
    pub const ALL: [Self; 3] = [Self::None, Self::Active, Self::PathResource];

    /// 返回稳定的 JSON 标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Active => "active",
            Self::PathResource => "path_resource",
        }
    }
}

/// 登记项使用的 HTTP method 白名单。
#[derive(Debug, Clone, Copy, Deserialize, Eq, Hash, PartialEq)]
pub enum HttpMethod {
    #[serde(rename = "GET")]
    Get,
    #[serde(rename = "HEAD")]
    Head,
    #[serde(rename = "POST")]
    Post,
    #[serde(rename = "PUT")]
    Put,
    #[serde(rename = "PATCH")]
    Patch,
    #[serde(rename = "DELETE")]
    Delete,
}

impl HttpMethod {
    /// 候选登记表允许的全部 HTTP method。
    pub const ALL: [Self; 6] = [
        Self::Get,
        Self::Head,
        Self::Post,
        Self::Put,
        Self::Patch,
        Self::Delete,
    ];

    /// 返回稳定的 HTTP method 文本。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Head => "HEAD",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

/// 路由登记项的生命周期状态。
#[derive(Debug, Clone, Copy, Deserialize, Eq, Hash, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum RegistryStatus {
    Active,
    Deprecated,
    ReviewRequired,
}

impl RegistryStatus {
    /// 返回稳定的 JSON 标识。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Deprecated => "deprecated",
            Self::ReviewRequired => "review_required",
        }
    }
}

/// 候选注册表中的一条接口描述。
#[derive(Debug, Clone, Deserialize, Eq, PartialEq)]
pub struct RouteRegistryEntry {
    pub operation_id: String,
    pub method: HttpMethod,
    pub path_template: String,
    pub access_type: AccessType,
    pub required_permissions: Vec<String>,
    pub organization_scope: OrganizationScope,
    pub application_scope: String,
    pub handler_module: String,
    pub mount_constructor: String,
    /// Prefix added by the router mount when the source module is nested.
    #[serde(default)]
    pub mount_prefix: String,
    /// Source-level Axum declaration that must remain present for this entry.
    pub route_declaration: String,
    pub source_path: String,
    pub status: RegistryStatus,
    /// Runtime policy evidence that protects this route family.
    pub runtime_policy: String,
}

/// 候选注册表。
#[derive(Debug, Clone, Deserialize, Eq, PartialEq)]
pub struct CandidateRouteRegistry {
    pub schema_version: u32,
    pub scope: String,
    pub status: RegistryStatus,
    pub entries: Vec<RouteRegistryEntry>,
}

/// 候选注册表解析或一致性校验失败。
#[derive(Debug)]
pub enum RouteRegistryError {
    Parse(serde_json::Error),
    InvalidMetadata {
        field: &'static str,
        expected: &'static str,
    },
    InvalidEntry {
        operation_id: String,
        field: &'static str,
        detail: String,
    },
    DuplicateOperationId(String),
    DuplicateMethodTemplate {
        method: HttpMethod,
        path_template: String,
    },
    MissingSource {
        operation_id: String,
        path: String,
    },
    MissingHandlerModule {
        operation_id: String,
        path: String,
    },
    SourceRead {
        operation_id: String,
        path: String,
        message: String,
    },
    MissingMountConstructor {
        operation_id: String,
        constructor: String,
        source_path: String,
    },
    MissingRouteDeclaration {
        operation_id: String,
        declaration: String,
        source_path: String,
    },
}

impl fmt::Display for RouteRegistryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(error) => {
                write!(formatter, "invalid candidate route registry JSON: {error}")
            }
            Self::InvalidMetadata { field, expected } => {
                write!(formatter, "invalid registry {field}; expected {expected}")
            }
            Self::InvalidEntry {
                operation_id,
                field,
                detail,
            } => write!(
                formatter,
                "invalid route entry {operation_id} field {field}: {detail}"
            ),
            Self::DuplicateOperationId(operation_id) => {
                write!(formatter, "duplicate operation_id: {operation_id}")
            }
            Self::DuplicateMethodTemplate {
                method,
                path_template,
            } => write!(
                formatter,
                "duplicate method/path_template: {} {path_template}",
                method.as_str()
            ),
            Self::MissingSource { operation_id, path } => {
                write!(
                    formatter,
                    "{operation_id} source path does not exist: {path}"
                )
            }
            Self::MissingHandlerModule { operation_id, path } => {
                write!(
                    formatter,
                    "{operation_id} handler module does not exist: {path}"
                )
            }
            Self::SourceRead {
                operation_id,
                path,
                message,
            } => write!(
                formatter,
                "cannot read {path} for {operation_id}: {message}"
            ),
            Self::MissingMountConstructor {
                operation_id,
                constructor,
                source_path,
            } => write!(
                formatter,
                "{constructor} for {operation_id} is not present in {source_path}"
            ),
            Self::MissingRouteDeclaration {
                operation_id,
                declaration,
                source_path,
            } => write!(
                formatter,
                "route declaration {declaration} for {operation_id} is not present in {source_path}"
            ),
        }
    }
}

impl std::error::Error for RouteRegistryError {}

impl From<serde_json::Error> for RouteRegistryError {
    fn from(error: serde_json::Error) -> Self {
        Self::Parse(error)
    }
}

impl CandidateRouteRegistry {
    /// 按稳定的 `operation_id` 查找接口登记项。
    ///
    /// 查询只返回登记表中的只读引用，不执行认证、授权或路由分派。
    pub fn find_by_operation_id(&self, operation_id: &str) -> Option<&RouteRegistryEntry> {
        self.entries
            .iter()
            .find(|entry| entry.operation_id == operation_id)
    }

    /// 按 HTTP method 和实际路径模板查找接口登记项。
    ///
    /// method 与路径模板必须同时匹配。该查询只描述候选登记项，不代表请求已经通过
    /// PEP 或 PDP 检查。
    pub fn find_by_method_and_path(
        &self,
        method: HttpMethod,
        path_template: &str,
    ) -> Option<&RouteRegistryEntry> {
        self.entries
            .iter()
            .find(|entry| entry.method == method && entry.path_template == path_template)
    }

    /// 校验候选表结构和登记项引用的源码证据。
    pub fn validate(&self) -> Result<(), RouteRegistryError> {
        self.validate_metadata()?;
        for entry in &self.entries {
            self.validate_source_reference(entry)?;
        }
        Ok(())
    }

    /// 校验策略运行所需的登记表结构，不读取源码路径。
    fn validate_metadata(&self) -> Result<(), RouteRegistryError> {
        if self.schema_version != 1 {
            return Err(RouteRegistryError::InvalidMetadata {
                field: "schema_version",
                expected: "1",
            });
        }
        if self.scope != "candidate_mount_groups" {
            return Err(RouteRegistryError::InvalidMetadata {
                field: "scope",
                expected: "candidate_mount_groups",
            });
        }
        if matches!(self.status, RegistryStatus::Deprecated) {
            return Err(RouteRegistryError::InvalidMetadata {
                field: "status",
                expected: "active or review_required",
            });
        }
        if self.entries.is_empty() {
            return Err(RouteRegistryError::InvalidMetadata {
                field: "entries",
                expected: "at least one entry",
            });
        }

        let mut operation_ids = HashSet::new();
        let mut method_templates = HashSet::new();
        for entry in &self.entries {
            Self::validate_entry(entry, &mut operation_ids, &mut method_templates)?;
        }
        Ok(())
    }

    fn validate_entry(
        entry: &RouteRegistryEntry,
        operation_ids: &mut HashSet<String>,
        method_templates: &mut HashSet<(HttpMethod, String)>,
    ) -> Result<(), RouteRegistryError> {
        if !operation_ids.insert(entry.operation_id.clone()) {
            return Err(RouteRegistryError::DuplicateOperationId(
                entry.operation_id.clone(),
            ));
        }
        if !method_templates.insert((entry.method, entry.path_template.clone())) {
            return Err(RouteRegistryError::DuplicateMethodTemplate {
                method: entry.method,
                path_template: entry.path_template.clone(),
            });
        }
        if entry.operation_id.trim().is_empty() {
            return Err(Self::invalid_entry(
                entry,
                "operation_id",
                "must not be empty",
            ));
        }
        if entry.path_template.trim().is_empty() || !entry.path_template.starts_with('/') {
            return Err(Self::invalid_entry(
                entry,
                "path_template",
                "must start with '/'",
            ));
        }
        if !entry.mount_prefix.is_empty()
            && (!entry.mount_prefix.starts_with('/') || entry.mount_prefix.ends_with('/'))
        {
            return Err(Self::invalid_entry(
                entry,
                "mount_prefix",
                "must be empty or a slash-prefixed path without a trailing slash",
            ));
        }
        if entry.application_scope.trim().is_empty() {
            return Err(Self::invalid_entry(
                entry,
                "application_scope",
                "must not be empty",
            ));
        }
        if entry.handler_module.trim().is_empty() {
            return Err(Self::invalid_entry(
                entry,
                "handler_module",
                "must not be empty",
            ));
        }
        if entry.mount_constructor.trim().is_empty() {
            return Err(Self::invalid_entry(
                entry,
                "mount_constructor",
                "must not be empty",
            ));
        }
        if entry.route_declaration.trim().is_empty() {
            return Err(Self::invalid_entry(
                entry,
                "route_declaration",
                "must not be empty",
            ));
        }
        if entry.source_path.trim().is_empty() {
            return Err(Self::invalid_entry(
                entry,
                "source_path",
                "must not be empty",
            ));
        }
        if entry.status == RegistryStatus::Deprecated {
            return Err(Self::invalid_entry(
                entry,
                "status",
                "candidate entries cannot be deprecated",
            ));
        }
        if entry.runtime_policy.trim().is_empty() {
            return Err(Self::invalid_entry(
                entry,
                "runtime_policy",
                "must identify runtime policy evidence",
            ));
        }
        for permission in &entry.required_permissions {
            if permission.trim().is_empty() {
                return Err(Self::invalid_entry(
                    entry,
                    "required_permissions",
                    "permission names must not be empty",
                ));
            }
        }
        Ok(())
    }

    fn validate_source_reference(
        &self,
        entry: &RouteRegistryEntry,
    ) -> Result<(), RouteRegistryError> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let source_path = validate_relative_path(root, entry, &entry.source_path)?;
        let handler_path = validate_relative_path(root, entry, &entry.handler_module)?;

        if !source_path.is_file() {
            return Err(RouteRegistryError::MissingSource {
                operation_id: entry.operation_id.clone(),
                path: entry.source_path.clone(),
            });
        }
        if !handler_path.is_file() {
            return Err(RouteRegistryError::MissingHandlerModule {
                operation_id: entry.operation_id.clone(),
                path: entry.handler_module.clone(),
            });
        }

        let source_text =
            fs::read_to_string(&source_path).map_err(|error| RouteRegistryError::SourceRead {
                operation_id: entry.operation_id.clone(),
                path: entry.source_path.clone(),
                message: error.to_string(),
            })?;
        if !source_text.contains(&entry.mount_constructor) {
            return Err(RouteRegistryError::MissingMountConstructor {
                operation_id: entry.operation_id.clone(),
                constructor: entry.mount_constructor.clone(),
                source_path: entry.source_path.clone(),
            });
        }
        let source_path_template = entry
            .path_template
            .strip_prefix(&entry.mount_prefix)
            .filter(|path| path.starts_with('/'))
            .unwrap_or(&entry.path_template);
        if !source_text.contains(source_path_template)
            || !source_text.contains(&entry.route_declaration)
        {
            return Err(RouteRegistryError::MissingRouteDeclaration {
                operation_id: entry.operation_id.clone(),
                declaration: entry.route_declaration.clone(),
                source_path: entry.source_path.clone(),
            });
        }
        Ok(())
    }

    fn invalid_entry(
        entry: &RouteRegistryEntry,
        field: &'static str,
        detail: &'static str,
    ) -> RouteRegistryError {
        RouteRegistryError::InvalidEntry {
            operation_id: entry.operation_id.clone(),
            field,
            detail: detail.to_owned(),
        }
    }
}

fn validate_relative_path(
    root: &Path,
    entry: &RouteRegistryEntry,
    relative_path: &str,
) -> Result<std::path::PathBuf, RouteRegistryError> {
    let path = Path::new(relative_path);
    if path.is_absolute()
        || path
            .components()
            .any(|component| component == Component::ParentDir)
    {
        return Err(RouteRegistryError::InvalidEntry {
            operation_id: entry.operation_id.clone(),
            field: "source_path",
            detail: "must be a repository-relative path".to_owned(),
        });
    }
    Ok(root.join(path))
}

/// 加载候选注册表并完整校验源码证据，供开发检查和 K4 源码清单验收使用。
/// 运行时 PDP 使用 `runtime_registry`，不依赖源码目录。
pub fn candidate_registry() -> Result<CandidateRouteRegistry, RouteRegistryError> {
    let registry: CandidateRouteRegistry = serde_json::from_str(CANDIDATE_REGISTRY_JSON)?;
    registry.validate()?;
    Ok(registry)
}

/// 加载运行时嵌入的策略登记表，只检查结构，不访问构建机源码目录。
pub(crate) fn runtime_registry() -> Result<CandidateRouteRegistry, RouteRegistryError> {
    let registry: CandidateRouteRegistry = serde_json::from_str(CANDIDATE_REGISTRY_JSON)?;
    registry.validate_metadata()?;
    Ok(registry)
}

/// `candidate_registry` 的命名别名，供调用方按加载语义使用。
pub fn load_candidate_registry() -> Result<CandidateRouteRegistry, RouteRegistryError> {
    candidate_registry()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_registry_uses_structural_validation_without_source_access() {
        let mut registry = runtime_registry().expect("embedded policy registry must validate");
        registry.entries[0].source_path = "src/missing_runtime_source.rs".to_owned();
        registry.entries[0].handler_module = "src/missing_runtime_handler.rs".to_owned();

        registry
            .validate_metadata()
            .expect("policy validation must not read source files");
        assert!(matches!(
            registry.validate(),
            Err(RouteRegistryError::MissingSource { .. })
        ));
    }
}
