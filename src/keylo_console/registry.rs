//! The product router mounts only operations with an explicit browser boundary.

use axum::routing::MethodFilter;

#[derive(Clone, Copy)]
pub enum ProductMethod {
    Get,
    Post,
    Put,
    Delete,
}

impl ProductMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Post => "post",
            Self::Put => "put",
            Self::Delete => "delete",
        }
    }

    pub fn filter(self) -> MethodFilter {
        match self {
            Self::Get => MethodFilter::GET,
            Self::Post => MethodFilter::POST,
            Self::Put => MethodFilter::PUT,
            Self::Delete => MethodFilter::DELETE,
        }
    }
}

#[derive(Clone, Copy)]
pub enum BrowserBoundary {
    /// Public read; validates origin and preserves a live browser session.
    Bootstrap,
    /// Anonymous cookie, exact origin, CSRF and deployment credential.
    Installation,
    SessionRead,
    Login,
    Logout,
    LoginVerification,
    StepUp,
    OrganizationSelection,
    InviteMember,
    AcceptInvitation,
    OrganizationMembers,
    OrganizationMember,
    OrganizationRoles,
    OrganizationRolePermissions,
    CreateOrganizationRole,
    OrganizationRoleEditContext,
    ReplaceOrganizationRole,
    OrganizationRole,
    OrganizationRoleMembers,
    MemberRoles,
    ReplaceMemberRoles,
    OrganizationAuditEvents,
    OperationReceipt,
    Business(BusinessBoundary),
}

#[derive(Clone, Copy)]
pub enum BusinessBoundary {
    AnnouncementApprovalWorkflowGet,
    AnnouncementApprovalDraft,
    AnnouncementApprovalPublish,
    AnnouncementApprovalDeactivate,
    OrganizationApprovalList,
    OrganizationApprovalSubmit,
    OrganizationApprovalGet,
    OrganizationApprovalDecision,
    OrganizationApprovalWithdrawal,
    OrganizationApprovalExecution,
    OrganizationJobList,
    OrganizationJobCreate,
    OrganizationJobImportPreview,
    OrganizationJobGet,
    OrganizationJobCancel,
    OrganizationJobResult,
    OrganizationFileList,
    OrganizationFileCreate,
    OrganizationFileGet,
    OrganizationFileDownload,
    PlatformWorkbench,
    OrganizationWorkbench,
    PlatformDashboardMetrics,
    OrganizationDashboardMetrics,
    PlatformDashboardHealth,
    OrganizationDashboardHealth,
    PlatformDashboardInsights,
    OrganizationDashboardInsights,
    PlatformDashboardLoginStatistics,
    OrganizationDashboardLoginStatistics,
    OrganizationDashboardDictionaryJobHealth,
    PlatformAnnouncementList,
    PlatformAnnouncementGet,
    PlatformAnnouncementCreate,
    PlatformAnnouncementReplace,
    PlatformAnnouncementStatus,
    OrganizationAnnouncementList,
    OrganizationAnnouncementGet,
    OrganizationAnnouncementCreate,
    OrganizationAnnouncementReplace,
    OrganizationAnnouncementStatus,
    PlatformPublishedAnnouncements,
    OrganizationPublishedAnnouncements,
    PlatformParameterList,
    PlatformParameterGet,
    PlatformParameterReplace,
    OrganizationParameterList,
    OrganizationParameterGet,
    OrganizationParameterReplace,
    PlatformAuditEvents,
    PlatformAccountList,
    PlatformAccountGet,
    PlatformAccountStatus,
    PlatformDictionaryList,
    PlatformDictionaryGet,
    PlatformDictionaryCreate,
    PlatformDictionaryReplace,
    OrganizationDictionaryList,
    OrganizationDictionaryGet,
    OrganizationDictionaryCreate,
    OrganizationDictionaryReplace,
    PublicDictionaryGet,
    PublishedOrganizationDictionaryGet,
}

impl BrowserBoundary {
    pub fn requires_organization_management(self) -> bool {
        matches!(
            self,
            Self::OrganizationMembers
                | Self::OrganizationMember
                | Self::InviteMember
                | Self::AcceptInvitation
                | Self::OrganizationRoles
                | Self::OrganizationRolePermissions
                | Self::CreateOrganizationRole
                | Self::OrganizationRoleEditContext
                | Self::ReplaceOrganizationRole
                | Self::OrganizationRole
                | Self::OrganizationRoleMembers
                | Self::MemberRoles
                | Self::ReplaceMemberRoles
                | Self::OrganizationAuditEvents
                | Self::OperationReceipt
                | Self::Business(_)
        )
    }
}

pub struct ProductRoute {
    pub id: &'static str,
    pub path: &'static str,
    pub method: ProductMethod,
    pub boundary: BrowserBoundary,
}

pub const PRODUCT_ROUTES: &[ProductRoute] = &[
    ProductRoute { id: "getAnnouncementApprovalWorkflow", path: "/api/v1/organizations/{organization_id}/approval-workflows/announcement-publication", method: ProductMethod::Get, boundary: BrowserBoundary::Business(BusinessBoundary::AnnouncementApprovalWorkflowGet) },
    ProductRoute { id: "replaceAnnouncementApprovalDraft", path: "/api/v1/organizations/{organization_id}/approval-workflows/announcement-publication/draft", method: ProductMethod::Put, boundary: BrowserBoundary::Business(BusinessBoundary::AnnouncementApprovalDraft) },
    ProductRoute { id: "publishAnnouncementApprovalWorkflow", path: "/api/v1/organizations/{organization_id}/approval-workflows/announcement-publication/publication", method: ProductMethod::Post, boundary: BrowserBoundary::Business(BusinessBoundary::AnnouncementApprovalPublish) },
    ProductRoute { id: "deactivateAnnouncementApprovalWorkflow", path: "/api/v1/organizations/{organization_id}/approval-workflows/announcement-publication/deactivation", method: ProductMethod::Post, boundary: BrowserBoundary::Business(BusinessBoundary::AnnouncementApprovalDeactivate) },
    ProductRoute { id: "listOrganizationApprovals", path: "/api/v1/organizations/{organization_id}/approvals", method: ProductMethod::Get, boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationApprovalList) },
    ProductRoute { id: "submitOrganizationApproval", path: "/api/v1/organizations/{organization_id}/approvals", method: ProductMethod::Post, boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationApprovalSubmit) },
    ProductRoute { id: "getOrganizationApproval", path: "/api/v1/organizations/{organization_id}/approvals/{approval_id}", method: ProductMethod::Get, boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationApprovalGet) },
    ProductRoute { id: "decideOrganizationApproval", path: "/api/v1/organizations/{organization_id}/approvals/{approval_id}/decision", method: ProductMethod::Post, boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationApprovalDecision) },
    ProductRoute { id: "withdrawOrganizationApproval", path: "/api/v1/organizations/{organization_id}/approvals/{approval_id}/withdrawal", method: ProductMethod::Post, boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationApprovalWithdrawal) },
    ProductRoute { id: "executeOrganizationApproval", path: "/api/v1/organizations/{organization_id}/approvals/{approval_id}/execution", method: ProductMethod::Post, boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationApprovalExecution) },
    ProductRoute {
        id: "previewOrganizationDictionaryImport",
        path: "/api/v1/organizations/{organization_id}/jobs/import-preview",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationJobImportPreview),
    },
    ProductRoute {
        id: "listOrganizationJobs",
        path: "/api/v1/organizations/{organization_id}/jobs",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationJobList),
    },
    ProductRoute {
        id: "createOrganizationJob",
        path: "/api/v1/organizations/{organization_id}/jobs",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationJobCreate),
    },
    ProductRoute {
        id: "getOrganizationJob",
        path: "/api/v1/organizations/{organization_id}/jobs/{job_id}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationJobGet),
    },
    ProductRoute {
        id: "cancelOrganizationJob",
        path: "/api/v1/organizations/{organization_id}/jobs/{job_id}/cancellation",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationJobCancel),
    },
    ProductRoute {
        id: "downloadOrganizationJobResult",
        path: "/api/v1/organizations/{organization_id}/jobs/{job_id}/result",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationJobResult),
    },
    ProductRoute {
        id: "listOrganizationFiles",
        path: "/api/v1/organizations/{organization_id}/files",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationFileList),
    },
    ProductRoute {
        id: "createOrganizationFile",
        path: "/api/v1/organizations/{organization_id}/files",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationFileCreate),
    },
    ProductRoute {
        id: "getOrganizationFile",
        path: "/api/v1/organizations/{organization_id}/files/{file_id}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationFileGet),
    },
    ProductRoute {
        id: "downloadOrganizationFile",
        path: "/api/v1/organizations/{organization_id}/files/{file_id}/content",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationFileDownload),
    },
    ProductRoute {
        id: "getWorkbench",
        path: "/api/v1/workbench",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformWorkbench),
    },
    ProductRoute {
        id: "getPlatformDashboardMetrics",
        path: "/api/v1/platform/dashboard/metrics",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformDashboardMetrics),
    },
    ProductRoute {
        id: "getOrganizationDashboardMetrics",
        path: "/api/v1/organizations/{organization_id}/dashboard/metrics",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationDashboardMetrics),
    },
    ProductRoute {
        id: "getPlatformDashboardHealth",
        path: "/api/v1/platform/dashboard/health",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformDashboardHealth),
    },
    ProductRoute {
        id: "getOrganizationDashboardHealth",
        path: "/api/v1/organizations/{organization_id}/dashboard/health",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationDashboardHealth),
    },
    ProductRoute {
        id: "getPlatformDashboardInsights",
        path: "/api/v1/platform/dashboard/insights",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformDashboardInsights),
    },
    ProductRoute {
        id: "getOrganizationDashboardInsights",
        path: "/api/v1/organizations/{organization_id}/dashboard/insights",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationDashboardInsights),
    },
    ProductRoute {
        id: "getPlatformDashboardLoginStatistics",
        path: "/api/v1/platform/dashboard/login-statistics",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformDashboardLoginStatistics),
    },
    ProductRoute {
        id: "getOrganizationDashboardLoginStatistics",
        path: "/api/v1/organizations/{organization_id}/dashboard/login-statistics",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationDashboardLoginStatistics),
    },
    ProductRoute {
        id: "getOrganizationDashboardDictionaryJobHealth",
        path: "/api/v1/organizations/{organization_id}/dashboard/dictionary-job-health",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(
            BusinessBoundary::OrganizationDashboardDictionaryJobHealth,
        ),
    },
    ProductRoute {
        id: "getOrganizationWorkbench",
        path: "/api/v1/organizations/{organization_id}/workbench",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationWorkbench),
    },
    ProductRoute {
        id: "listPlatformAnnouncements",
        path: "/api/v1/platform/announcements",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformAnnouncementList),
    },
    ProductRoute {
        id: "createPlatformAnnouncement",
        path: "/api/v1/platform/announcements",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformAnnouncementCreate),
    },
    ProductRoute {
        id: "getPlatformAnnouncement",
        path: "/api/v1/platform/announcements/{announcement_id}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformAnnouncementGet),
    },
    ProductRoute {
        id: "replacePlatformAnnouncement",
        path: "/api/v1/platform/announcements/{announcement_id}",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformAnnouncementReplace),
    },
    ProductRoute {
        id: "setPlatformAnnouncementStatus",
        path: "/api/v1/platform/announcements/{announcement_id}/status",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformAnnouncementStatus),
    },
    ProductRoute {
        id: "listOrganizationAnnouncements",
        path: "/api/v1/organizations/{organization_id}/announcements",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationAnnouncementList),
    },
    ProductRoute {
        id: "createOrganizationAnnouncement",
        path: "/api/v1/organizations/{organization_id}/announcements",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationAnnouncementCreate),
    },
    ProductRoute {
        id: "getOrganizationAnnouncement",
        path: "/api/v1/organizations/{organization_id}/announcements/{announcement_id}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationAnnouncementGet),
    },
    ProductRoute {
        id: "replaceOrganizationAnnouncement",
        path: "/api/v1/organizations/{organization_id}/announcements/{announcement_id}",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationAnnouncementReplace),
    },
    ProductRoute {
        id: "setOrganizationAnnouncementStatus",
        path: "/api/v1/organizations/{organization_id}/announcements/{announcement_id}/status",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationAnnouncementStatus),
    },
    ProductRoute {
        id: "listPublishedAnnouncements",
        path: "/api/v1/published-announcements",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformPublishedAnnouncements),
    },
    ProductRoute {
        id: "listPublishedOrganizationAnnouncements",
        path: "/api/v1/organizations/{organization_id}/published-announcements",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationPublishedAnnouncements),
    },
    ProductRoute {
        id: "listPlatformParameters",
        path: "/api/v1/platform/parameters",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformParameterList),
    },
    ProductRoute {
        id: "getPlatformParameter",
        path: "/api/v1/platform/parameters/{key}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformParameterGet),
    },
    ProductRoute {
        id: "replacePlatformParameter",
        path: "/api/v1/platform/parameters/{key}",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformParameterReplace),
    },
    ProductRoute {
        id: "listOrganizationParameters",
        path: "/api/v1/organizations/{organization_id}/parameters",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationParameterList),
    },
    ProductRoute {
        id: "getOrganizationParameter",
        path: "/api/v1/organizations/{organization_id}/parameters/{key}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationParameterGet),
    },
    ProductRoute {
        id: "replaceOrganizationParameter",
        path: "/api/v1/organizations/{organization_id}/parameters/{key}",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationParameterReplace),
    },
    ProductRoute {
        id: "listPlatformAuditEvents",
        path: "/api/v1/platform/audit-events",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformAuditEvents),
    },
    ProductRoute {
        id: "listPlatformAccounts",
        path: "/api/v1/platform/accounts",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformAccountList),
    },
    ProductRoute {
        id: "getPlatformAccount",
        path: "/api/v1/platform/accounts/{user_id}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformAccountGet),
    },
    ProductRoute {
        id: "replacePlatformAccountStatus",
        path: "/api/v1/platform/accounts/{user_id}/status",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformAccountStatus),
    },
    ProductRoute {
        id: "listPlatformDictionaries",
        path: "/api/v1/platform/dictionaries",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformDictionaryList),
    },
    ProductRoute {
        id: "createPlatformDictionary",
        path: "/api/v1/platform/dictionaries",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformDictionaryCreate),
    },
    ProductRoute {
        id: "getPlatformDictionary",
        path: "/api/v1/platform/dictionaries/{code}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformDictionaryGet),
    },
    ProductRoute {
        id: "replacePlatformDictionary",
        path: "/api/v1/platform/dictionaries/{code}",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformDictionaryReplace),
    },
    ProductRoute {
        id: "listOrganizationDictionaries",
        path: "/api/v1/organizations/{organization_id}/dictionaries",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationDictionaryList),
    },
    ProductRoute {
        id: "createOrganizationDictionary",
        path: "/api/v1/organizations/{organization_id}/dictionaries",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationDictionaryCreate),
    },
    ProductRoute {
        id: "getOrganizationDictionary",
        path: "/api/v1/organizations/{organization_id}/dictionaries/{code}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationDictionaryGet),
    },
    ProductRoute {
        id: "replaceOrganizationDictionary",
        path: "/api/v1/organizations/{organization_id}/dictionaries/{code}",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationDictionaryReplace),
    },
    ProductRoute {
        id: "getPublicDictionary",
        path: "/api/v1/public/dictionaries/{code}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PublicDictionaryGet),
    },
    ProductRoute {
        id: "getPublishedOrganizationDictionary",
        path: "/api/v1/organizations/{organization_id}/published-dictionaries/{code}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PublishedOrganizationDictionaryGet),
    },
    ProductRoute {
        id: "getBootstrap",
        path: "/api/v1/bootstrap",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Bootstrap,
    },
    ProductRoute {
        id: "install",
        path: "/api/v1/installation",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Installation,
    },
    ProductRoute {
        id: "getSession",
        path: "/api/v1/session",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::SessionRead,
    },
    ProductRoute {
        id: "login",
        path: "/api/v1/session",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Login,
    },
    ProductRoute {
        id: "logout",
        path: "/api/v1/session",
        method: ProductMethod::Delete,
        boundary: BrowserBoundary::Logout,
    },
    ProductRoute {
        id: "verifyLogin",
        path: "/api/v1/session/verification",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::LoginVerification,
    },
    ProductRoute {
        id: "verifyStepUp",
        path: "/api/v1/session/step-up",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::StepUp,
    },
    ProductRoute {
        id: "selectOrganization",
        path: "/api/v1/session/organization",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::OrganizationSelection,
    },
    ProductRoute {
        id: "inviteMember",
        path: "/api/v1/organizations/{organization_id}/invitations",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::InviteMember,
    },
    ProductRoute {
        id: "acceptInvitation",
        path: "/api/v1/invitations/accept",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::AcceptInvitation,
    },
    ProductRoute {
        id: "listOrganizationMembers",
        path: "/api/v1/organizations/{organization_id}/members",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::OrganizationMembers,
    },
    ProductRoute {
        id: "getOrganizationMember",
        path: "/api/v1/organizations/{organization_id}/members/{member_id}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::OrganizationMember,
    },
    ProductRoute {
        id: "listOrganizationRoles",
        path: "/api/v1/organizations/{organization_id}/roles",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::OrganizationRoles,
    },
    ProductRoute { id: "listOrganizationRolePermissions", path: "/api/v1/organizations/{organization_id}/role-permissions", method: ProductMethod::Get, boundary: BrowserBoundary::OrganizationRolePermissions },
    ProductRoute { id: "createOrganizationRole", path: "/api/v1/organizations/{organization_id}/roles", method: ProductMethod::Post, boundary: BrowserBoundary::CreateOrganizationRole },
    ProductRoute { id: "getOrganizationRole", path: "/api/v1/organizations/{organization_id}/roles/{role_id}", method: ProductMethod::Get, boundary: BrowserBoundary::OrganizationRole },
    ProductRoute { id: "getOrganizationRoleEditContext", path: "/api/v1/organizations/{organization_id}/roles/{role_id}/edit-context", method: ProductMethod::Get, boundary: BrowserBoundary::OrganizationRoleEditContext },
    ProductRoute { id: "replaceOrganizationRole", path: "/api/v1/organizations/{organization_id}/roles/{role_id}", method: ProductMethod::Put, boundary: BrowserBoundary::ReplaceOrganizationRole },
    ProductRoute { id: "listOrganizationRoleMembers", path: "/api/v1/organizations/{organization_id}/roles/{role_id}/members", method: ProductMethod::Get, boundary: BrowserBoundary::OrganizationRoleMembers },
    ProductRoute {
        id: "getMemberRoles",
        path: "/api/v1/organizations/{organization_id}/members/{member_id}/roles",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::MemberRoles,
    },
    ProductRoute {
        id: "replaceMemberRoles",
        path: "/api/v1/organizations/{organization_id}/members/{member_id}/roles",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::ReplaceMemberRoles,
    },
    ProductRoute {
        id: "listOrganizationAuditEvents",
        path: "/api/v1/organizations/{organization_id}/audit-events",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::OrganizationAuditEvents,
    },
    ProductRoute {
        id: "getOperation",
        path: "/api/v1/operations/{operation_id}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::OperationReceipt,
    },
];
