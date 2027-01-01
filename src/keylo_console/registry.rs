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
    SessionActivity,
    SessionPolicyGet,
    SessionPolicyReplace,
    AccountTotpGet,
    AccountTotpEnroll,
    AccountTotpVerify,
    AccountTotpDisable,
    AccountTotpRecoveryGet,
    RegenerateAccountTotpRecoveryCodes,
    StartAccountTotpRebind,
    ConfirmAccountTotpRebind,
    AccountTotpNotifications,
    AccountEmailGet,
    AccountEmailRequest,
    AccountEmailResend,
    AccountEmailCancel,
    MyProfileGet,
    MyProfileReplace,
    MyWorkspaceTabsGet,
    MyWorkspaceTabsReplace,
    InboxList,
    InboxDetail,
    InboxState,
    Login,
    Logout,
    LoginVerification,
    StepUp,
    OrganizationSelection,
    InviteMember,
    InvitationHistory,
    AcceptInvitation,
    OrganizationMembers,
    OrganizationMember,
    OrganizationRoles,
    OrganizationRolePermissions,
    CreateOrganizationRole,
    OrganizationRoleEditContext,
    ReplaceOrganizationRole,
    ReplaceOrganizationRoleStatus,
    DepartmentList,
    DepartmentCreate,
    DepartmentDetail,
    DepartmentReplace,
    DepartmentStatus,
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
    OrganizationApplicationList,
    OrganizationApplicationCreate,
    OrganizationApplicationGet,
    OrganizationApplicationReplace,
    OrganizationApplicationStatus,
    ApplicationOidcGet,
    ApplicationOidcCreate,
    ApplicationOidcReplace,
    ApplicationOidcRotate,
    AnnouncementApprovalWorkflowGet,
    AnnouncementArchiveApprovalWorkflowGet,
    AnnouncementApprovalDraft,
    AnnouncementArchiveApprovalDraft,
    AnnouncementApprovalPublish,
    AnnouncementArchiveApprovalPublish,
    AnnouncementApprovalDeactivate,
    AnnouncementArchiveApprovalDeactivate,
    OrganizationApprovalList,
    OrganizationApprovalSubmit,
    OrganizationApprovalGet,
    OrganizationApprovalDecision,
    OrganizationApprovalWithdrawal,
    OrganizationApprovalExecution,
    OrganizationJobCatalog,
    OrganizationJobList,
    OrganizationJobCreate,
    OrganizationJobImportPreview,
    OrganizationJobGet,
    OrganizationJobCancel,
    OrganizationJobResult,
    OrganizationJobResultDelete,
    OrganizationFileList,
    OrganizationFileCreate,
    OrganizationFileGet,
    OrganizationFileDelete,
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
    PlatformIdentitySourceList,
    PlatformIdentitySourceCreate,
    PlatformIdentitySourceGet,
    PlatformIdentitySourceEdit,
    PlatformIdentitySourceStatus,
    PlatformCertificateList,
    PlatformRenewalAlerts,
    PlatformCertificateGet,
    PlatformCertificateRevocation,
    PlatformRenewalRecoveryGet,
    PlatformRenewalRecoveryQueue,
    PlatformTrustDomainList,
    PlatformTrustDomainCreate,
    PlatformTrustDomainGet,
    PlatformTrustDomainStatus,
    PlatformCertificateProfileList,
    PlatformCertificateProfileCreate,
    PlatformCertificateProfileGet,
    PlatformCertificateProfileStatus,
    PlatformWorkloadIdentityList,
    PlatformWorkloadIdentityCreate,
    PlatformWorkloadIdentityCandidates,
    PlatformWorkloadIdentityGet,
    PlatformWorkloadIdentityStatus,
    PlatformDictionaryList,
    PlatformDictionaryGet,
    PlatformDictionaryCreate,
    PlatformDictionaryReplace,
    PlatformDictionaryDelete,
    OrganizationDictionaryList,
    OrganizationDictionaryGet,
    OrganizationDictionaryCreate,
    OrganizationDictionaryReplace,
    OrganizationDictionaryDelete,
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
                | Self::InvitationHistory
                | Self::AcceptInvitation
                | Self::OrganizationRoles
                | Self::OrganizationRolePermissions
                | Self::CreateOrganizationRole
                | Self::OrganizationRoleEditContext
                | Self::ReplaceOrganizationRole
                | Self::ReplaceOrganizationRoleStatus
                | Self::DepartmentList
                | Self::DepartmentCreate
                | Self::DepartmentDetail
                | Self::DepartmentReplace
                | Self::DepartmentStatus
                | Self::OrganizationRole
                | Self::OrganizationRoleMembers
                | Self::MemberRoles
                | Self::ReplaceMemberRoles
                | Self::OrganizationAuditEvents
                | Self::InboxList
                | Self::InboxDetail
                | Self::InboxState
                | Self::Business(_)
        )
    }

    /// Inbox data is part of the resources module.
    pub fn requires_resources(self) -> bool {
        matches!(self, Self::InboxList | Self::InboxDetail | Self::InboxState)
    }
}

#[derive(Clone, Copy)]
pub struct ProductRoute {
    pub id: &'static str,
    pub path: &'static str,
    pub method: ProductMethod,
    pub boundary: BrowserBoundary,
}

pub use super::registry_routes::PRODUCT_ROUTES;
