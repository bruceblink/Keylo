//! Product operations and their browser boundaries.
use super::registry::{BrowserBoundary, BusinessBoundary, ProductMethod, ProductRoute};

const RESOURCE_ROUTES: &[ProductRoute] = &[
    ProductRoute { id: "listOrganizationApplications", path: "/api/v1/organizations/{organization_id}/applications", method: ProductMethod::Get, boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationApplicationList) },
    ProductRoute { id: "createOrganizationApplication", path: "/api/v1/organizations/{organization_id}/applications", method: ProductMethod::Post, boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationApplicationCreate) },
    ProductRoute { id: "getOrganizationApplication", path: "/api/v1/organizations/{organization_id}/applications/{application_id}", method: ProductMethod::Get, boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationApplicationGet) },
    ProductRoute { id: "replaceOrganizationApplication", path: "/api/v1/organizations/{organization_id}/applications/{application_id}", method: ProductMethod::Put, boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationApplicationReplace) },
    ProductRoute { id: "replaceOrganizationApplicationStatus", path: "/api/v1/organizations/{organization_id}/applications/{application_id}/status", method: ProductMethod::Put, boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationApplicationStatus) },
    ProductRoute { id: "getApplicationOidcClient", path: "/api/v1/organizations/{organization_id}/applications/{application_id}/oidc-client", method: ProductMethod::Get, boundary: BrowserBoundary::Business(BusinessBoundary::ApplicationOidcGet) },
    ProductRoute { id: "createApplicationOidcClient", path: "/api/v1/organizations/{organization_id}/applications/{application_id}/oidc-client", method: ProductMethod::Post, boundary: BrowserBoundary::Business(BusinessBoundary::ApplicationOidcCreate) },
    ProductRoute { id: "replaceApplicationOidcClient", path: "/api/v1/organizations/{organization_id}/applications/{application_id}/oidc-client", method: ProductMethod::Put, boundary: BrowserBoundary::Business(BusinessBoundary::ApplicationOidcReplace) },
    ProductRoute { id: "rotateApplicationOidcClientSecret", path: "/api/v1/organizations/{organization_id}/applications/{application_id}/oidc-client/rotate-secret", method: ProductMethod::Post, boundary: BrowserBoundary::Business(BusinessBoundary::ApplicationOidcRotate) },
    ProductRoute { id: "getAnnouncementApprovalWorkflow", path: "/api/v1/organizations/{organization_id}/approval-workflows/announcement-publication", method: ProductMethod::Get, boundary: BrowserBoundary::Business(BusinessBoundary::AnnouncementApprovalWorkflowGet) },
    ProductRoute { id: "getAnnouncementArchiveApprovalWorkflow", path: "/api/v1/organizations/{organization_id}/approval-workflows/announcement-archival", method: ProductMethod::Get, boundary: BrowserBoundary::Business(BusinessBoundary::AnnouncementArchiveApprovalWorkflowGet) },
    ProductRoute { id: "replaceAnnouncementApprovalDraft", path: "/api/v1/organizations/{organization_id}/approval-workflows/announcement-publication/draft", method: ProductMethod::Put, boundary: BrowserBoundary::Business(BusinessBoundary::AnnouncementApprovalDraft) },
    ProductRoute { id: "replaceAnnouncementArchiveApprovalDraft", path: "/api/v1/organizations/{organization_id}/approval-workflows/announcement-archival/draft", method: ProductMethod::Put, boundary: BrowserBoundary::Business(BusinessBoundary::AnnouncementArchiveApprovalDraft) },
    ProductRoute { id: "publishAnnouncementApprovalWorkflow", path: "/api/v1/organizations/{organization_id}/approval-workflows/announcement-publication/publication", method: ProductMethod::Post, boundary: BrowserBoundary::Business(BusinessBoundary::AnnouncementApprovalPublish) },
    ProductRoute { id: "publishAnnouncementArchiveApprovalWorkflow", path: "/api/v1/organizations/{organization_id}/approval-workflows/announcement-archival/publication", method: ProductMethod::Post, boundary: BrowserBoundary::Business(BusinessBoundary::AnnouncementArchiveApprovalPublish) },
    ProductRoute { id: "deactivateAnnouncementApprovalWorkflow", path: "/api/v1/organizations/{organization_id}/approval-workflows/announcement-publication/deactivation", method: ProductMethod::Post, boundary: BrowserBoundary::Business(BusinessBoundary::AnnouncementApprovalDeactivate) },
    ProductRoute { id: "deactivateAnnouncementArchiveApprovalWorkflow", path: "/api/v1/organizations/{organization_id}/approval-workflows/announcement-archival/deactivation", method: ProductMethod::Post, boundary: BrowserBoundary::Business(BusinessBoundary::AnnouncementArchiveApprovalDeactivate) },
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
        id: "getOrganizationJobCatalog",
        path: "/api/v1/organizations/{organization_id}/jobs/catalog",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationJobCatalog),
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
        id: "deleteOrganizationJobResult",
        path: "/api/v1/organizations/{organization_id}/jobs/{job_id}/result",
        method: ProductMethod::Delete,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationJobResultDelete),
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
        id: "deleteOrganizationFile",
        path: "/api/v1/organizations/{organization_id}/files/{file_id}",
        method: ProductMethod::Delete,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationFileDelete),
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
        id: "listPlatformWorkloadIdentities",
        path: "/api/v1/platform/workload-identities",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformWorkloadIdentityList),
    },
    ProductRoute {
        id: "createPlatformWorkloadIdentity",
        path: "/api/v1/platform/workload-identities",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformWorkloadIdentityCreate),
    },
    ProductRoute {
        id: "listPlatformWorkloadIdentityCandidates",
        path: "/api/v1/platform/workload-identity-candidates",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformWorkloadIdentityCandidates),
    },
    ProductRoute {
        id: "getPlatformWorkloadIdentity",
        path: "/api/v1/platform/workload-identities/{binding_id}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformWorkloadIdentityGet),
    },
    ProductRoute {
        id: "replacePlatformWorkloadIdentityStatus",
        path: "/api/v1/platform/workload-identities/{binding_id}/status",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformWorkloadIdentityStatus),
    },
    ProductRoute {
        id: "listPlatformCertificates",
        path: "/api/v1/platform/certificates",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformCertificateList),
    },
    ProductRoute {
        id: "listPlatformCertificateRenewalAlerts",
        path: "/api/v1/platform/certificate-renewal-alerts",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformRenewalAlerts),
    },
    ProductRoute {
        id: "getPlatformCertificate",
        path: "/api/v1/platform/certificates/{certificate_id}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformCertificateGet),
    },
    ProductRoute {
        id: "revokePlatformCertificate",
        path: "/api/v1/platform/certificates/{certificate_id}/revocation",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformCertificateRevocation),
    },
    ProductRoute {
        id: "getPlatformCertificateRenewalRecovery",
        path: "/api/v1/platform/certificates/{certificate_id}/renewal-recovery",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformRenewalRecoveryGet),
    },
    ProductRoute {
        id: "queuePlatformCertificateRenewalRecovery",
        path: "/api/v1/platform/certificates/{certificate_id}/renewal-recovery",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformRenewalRecoveryQueue),
    },
    ProductRoute {
        id: "listPlatformIdentitySources",
        path: "/api/v1/platform/identity-sources",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformIdentitySourceList),
    },
    ProductRoute {
        id: "createPlatformIdentitySource",
        path: "/api/v1/platform/identity-sources",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformIdentitySourceCreate),
    },
    ProductRoute {
        id: "replacePlatformIdentitySource",
        path: "/api/v1/platform/identity-sources/{source_id}",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformIdentitySourceEdit),
    },
    ProductRoute {
        id: "getPlatformIdentitySource",
        path: "/api/v1/platform/identity-sources/{source_id}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformIdentitySourceGet),
    },
    ProductRoute {
        id: "replacePlatformIdentitySourceStatus",
        path: "/api/v1/platform/identity-sources/{source_id}/status",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformIdentitySourceStatus),
    },
    ProductRoute {
        id: "createPlatformTrustDomain",
        path: "/api/v1/platform/trust-domains",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformTrustDomainCreate),
    },
    ProductRoute {
        id: "listPlatformTrustDomains",
        path: "/api/v1/platform/trust-domains",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformTrustDomainList),
    },
    ProductRoute {
        id: "getPlatformTrustDomain",
        path: "/api/v1/platform/trust-domains/{trust_domain_id}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformTrustDomainGet),
    },
    ProductRoute {
        id: "disablePlatformTrustDomain",
        path: "/api/v1/platform/trust-domains/{trust_domain_id}/status",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformTrustDomainStatus),
    },
    ProductRoute {
        id: "createPlatformCertificateProfile",
        path: "/api/v1/platform/certificate-profiles",
        method: ProductMethod::Post,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformCertificateProfileCreate),
    },
    ProductRoute {
        id: "listPlatformCertificateProfiles",
        path: "/api/v1/platform/certificate-profiles",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformCertificateProfileList),
    },
    ProductRoute {
        id: "getPlatformCertificateProfile",
        path: "/api/v1/platform/certificate-profiles/{profile_id}",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformCertificateProfileGet),
    },
    ProductRoute {
        id: "activatePlatformCertificateProfile",
        path: "/api/v1/platform/certificate-profiles/{profile_id}/status",
        method: ProductMethod::Put,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformCertificateProfileStatus),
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
        id: "deletePlatformDictionary",
        path: "/api/v1/platform/dictionaries/{code}",
        method: ProductMethod::Delete,
        boundary: BrowserBoundary::Business(BusinessBoundary::PlatformDictionaryDelete),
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
        id: "deleteOrganizationDictionary",
        path: "/api/v1/organizations/{organization_id}/dictionaries/{code}",
        method: ProductMethod::Delete,
        boundary: BrowserBoundary::Business(BusinessBoundary::OrganizationDictionaryDelete),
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
];

#[path = "registry_access_routes.rs"]
mod access;

const fn join_routes<const N: usize>(
    resources: &[ProductRoute],
    access: &[ProductRoute],
) -> [ProductRoute; N] {
    let mut routes = [resources[0]; N];
    let mut i = 0;
    while i < resources.len() {
        routes[i] = resources[i];
        i += 1;
    }
    let mut j = 0;
    while j < access.len() {
        routes[i + j] = access[j];
        j += 1;
    }
    routes
}

const ROUTES: [ProductRoute; RESOURCE_ROUTES.len() + access::ACCESS_ROUTES.len()] =
    join_routes(RESOURCE_ROUTES, access::ACCESS_ROUTES);
pub const PRODUCT_ROUTES: &[ProductRoute] = &ROUTES;
