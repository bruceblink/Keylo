//! K4 角色继承和组合的候选模型。
//!
//! 本模块只计算内存中的角色权限闭包。它不读取数据库，不修改现有 RBAC 查询，
//! 也不参与运行时授权。角色边的方向是 `parent -> child`，表示 child 继承
//! parent 的直接权限。未知角色和未知权限都返回拒绝错误。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// 角色或权限标识的类别，用于报告空标识错误。
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum IdentifierKind {
    Role,
    Permission,
}

impl fmt::Display for IdentifierKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Role => formatter.write_str("role"),
            Self::Permission => formatter.write_str("permission"),
        }
    }
}

/// 强类型角色标识。
#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct RoleId(String);

impl RoleId {
    /// 创建非空角色标识。
    pub fn new(value: impl Into<String>) -> Result<Self, RoleGraphError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(RoleGraphError::EmptyIdentifier {
                kind: IdentifierKind::Role,
            });
        }
        Ok(Self(value))
    }

    /// 返回角色标识文本。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RoleId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// 强类型权限标识。
#[derive(Debug, Clone, Eq, Ord, PartialEq, PartialOrd)]
pub struct PermissionName(String);

impl PermissionName {
    /// 创建非空权限标识。
    pub fn new(value: impl Into<String>) -> Result<Self, RoleGraphError> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(RoleGraphError::EmptyIdentifier {
                kind: IdentifierKind::Permission,
            });
        }
        Ok(Self(value))
    }

    /// 返回权限标识文本。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PermissionName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// 角色图构造和权限闭包计算失败。
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum RoleGraphError {
    InvalidBudget,
    EmptyIdentifier { kind: IdentifierKind },
    DuplicateRole(RoleId),
    DuplicatePermission(PermissionName),
    UnknownRole(RoleId),
    UnknownPermission(PermissionName),
    DuplicateInheritance { parent: RoleId, child: RoleId },
    InheritanceCycle { parent: RoleId, child: RoleId },
    BudgetExceeded { limit: usize },
}

impl fmt::Display for RoleGraphError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBudget => formatter.write_str("role_graph_budget_must_be_positive"),
            Self::EmptyIdentifier { kind } => write!(formatter, "{kind}_identifier_empty"),
            Self::DuplicateRole(role) => write!(formatter, "duplicate_role: {role}"),
            Self::DuplicatePermission(permission) => {
                write!(formatter, "duplicate_permission: {permission}")
            }
            Self::UnknownRole(role) => write!(formatter, "unknown_role: {role}"),
            Self::UnknownPermission(permission) => {
                write!(formatter, "unknown_permission: {permission}")
            }
            Self::DuplicateInheritance { parent, child } => {
                write!(formatter, "duplicate_inheritance: {parent}->{child}")
            }
            Self::InheritanceCycle { parent, child } => {
                write!(formatter, "inheritance_cycle: {parent}->{child}")
            }
            Self::BudgetExceeded { limit } => {
                write!(formatter, "role_graph_budget_exceeded: limit={limit}")
            }
        }
    }
}

impl std::error::Error for RoleGraphError {}

/// 角色继承图的候选实现。
///
/// `parent -> child` 表示 child 继承 parent 的权限。`BTreeMap`/`BTreeSet`
/// 保证输出顺序稳定，便于审计和固定测试。图只保留已注册的角色和权限。
#[derive(Debug, Clone)]
pub struct RoleGraph {
    max_roles: usize,
    roles: BTreeSet<RoleId>,
    permissions: BTreeSet<PermissionName>,
    direct_permissions: BTreeMap<RoleId, BTreeSet<PermissionName>>,
    children_by_parent: BTreeMap<RoleId, BTreeSet<RoleId>>,
    parents_by_child: BTreeMap<RoleId, BTreeSet<RoleId>>,
}

impl RoleGraph {
    /// 创建具有角色节点上限的空图。
    pub fn new(max_roles: usize) -> Result<Self, RoleGraphError> {
        if max_roles == 0 {
            return Err(RoleGraphError::InvalidBudget);
        }
        Ok(Self {
            max_roles,
            roles: BTreeSet::new(),
            permissions: BTreeSet::new(),
            direct_permissions: BTreeMap::new(),
            children_by_parent: BTreeMap::new(),
            parents_by_child: BTreeMap::new(),
        })
    }

    /// 注册一个角色。角色数量达到预算后拒绝新增节点。
    pub fn add_role(&mut self, role: RoleId) -> Result<(), RoleGraphError> {
        if self.roles.contains(&role) {
            return Err(RoleGraphError::DuplicateRole(role));
        }
        if self.roles.len() >= self.max_roles {
            return Err(RoleGraphError::BudgetExceeded {
                limit: self.max_roles,
            });
        }
        self.direct_permissions
            .insert(role.clone(), BTreeSet::new());
        self.children_by_parent
            .insert(role.clone(), BTreeSet::new());
        self.parents_by_child.insert(role.clone(), BTreeSet::new());
        self.roles.insert(role);
        Ok(())
    }

    /// 注册一个权限名称。
    pub fn add_permission(&mut self, permission: PermissionName) -> Result<(), RoleGraphError> {
        if !self.permissions.insert(permission.clone()) {
            return Err(RoleGraphError::DuplicatePermission(permission));
        }
        Ok(())
    }

    /// 为角色登记直接权限。
    pub fn grant_direct_permission(
        &mut self,
        role: &RoleId,
        permission: &PermissionName,
    ) -> Result<(), RoleGraphError> {
        if !self.roles.contains(role) {
            return Err(RoleGraphError::UnknownRole(role.clone()));
        }
        if !self.permissions.contains(permission) {
            return Err(RoleGraphError::UnknownPermission(permission.clone()));
        }
        self.direct_permissions
            .get_mut(role)
            .expect("registered role must have a permission set")
            .insert(permission.clone());
        Ok(())
    }

    /// 添加 parent 到 child 的继承边。
    pub fn add_inheritance(
        &mut self,
        parent: &RoleId,
        child: &RoleId,
    ) -> Result<(), RoleGraphError> {
        if !self.roles.contains(parent) {
            return Err(RoleGraphError::UnknownRole(parent.clone()));
        }
        if !self.roles.contains(child) {
            return Err(RoleGraphError::UnknownRole(child.clone()));
        }
        let children = self
            .children_by_parent
            .get(parent)
            .expect("registered role must have child set");
        if children.contains(child) {
            return Err(RoleGraphError::DuplicateInheritance {
                parent: parent.clone(),
                child: child.clone(),
            });
        }
        if parent == child || self.reaches(child, parent)? {
            return Err(RoleGraphError::InheritanceCycle {
                parent: parent.clone(),
                child: child.clone(),
            });
        }
        self.children_by_parent
            .get_mut(parent)
            .expect("registered role must have child set")
            .insert(child.clone());
        self.parents_by_child
            .get_mut(child)
            .expect("registered role must have parent set")
            .insert(parent.clone());
        Ok(())
    }

    /// 计算角色的有效权限。无直接权限和无继承权限时返回空集合，即默认拒绝。
    pub fn effective_permissions(
        &self,
        role: &RoleId,
    ) -> Result<Vec<PermissionName>, RoleGraphError> {
        self.effective_permissions_with_budget(role, self.max_roles)
    }

    /// 使用调用方提供的遍历上限计算有效权限。
    pub fn effective_permissions_with_budget(
        &self,
        role: &RoleId,
        max_visited_roles: usize,
    ) -> Result<Vec<PermissionName>, RoleGraphError> {
        if max_visited_roles == 0 {
            return Err(RoleGraphError::InvalidBudget);
        }
        if !self.roles.contains(role) {
            return Err(RoleGraphError::UnknownRole(role.clone()));
        }

        let mut pending = vec![role.clone()];
        let mut visited = BTreeSet::new();
        let mut permissions = BTreeSet::new();
        while let Some(current) = pending.pop() {
            if !visited.insert(current.clone()) {
                continue;
            }
            if visited.len() > max_visited_roles {
                return Err(RoleGraphError::BudgetExceeded {
                    limit: max_visited_roles,
                });
            }
            if let Some(direct) = self.direct_permissions.get(&current) {
                permissions.extend(direct.iter().cloned());
            }
            if let Some(parents) = self.parents_by_child.get(&current) {
                pending.extend(parents.iter().cloned());
            }
        }
        Ok(permissions.into_iter().collect())
    }

    fn reaches(&self, start: &RoleId, target: &RoleId) -> Result<bool, RoleGraphError> {
        let mut pending = vec![start.clone()];
        let mut visited = BTreeSet::new();
        while let Some(current) = pending.pop() {
            if !visited.insert(current.clone()) {
                continue;
            }
            if visited.len() > self.max_roles {
                return Err(RoleGraphError::BudgetExceeded {
                    limit: self.max_roles,
                });
            }
            if &current == target {
                return Ok(true);
            }
            if let Some(children) = self.children_by_parent.get(&current) {
                pending.extend(children.iter().cloned());
            }
        }
        Ok(false)
    }
}
