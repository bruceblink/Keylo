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
    OrganizationRoles,
    MemberRoles,
    ReplaceMemberRoles,
    OrganizationAuditEvents,
    OperationReceipt,
}

impl BrowserBoundary {
    pub fn requires_organization_management(self) -> bool {
        matches!(
            self,
            Self::OrganizationMembers
                | Self::InviteMember
                | Self::AcceptInvitation
                | Self::OrganizationRoles
                | Self::MemberRoles
                | Self::ReplaceMemberRoles
                | Self::OrganizationAuditEvents
                | Self::OperationReceipt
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
        id: "listOrganizationRoles",
        path: "/api/v1/organizations/{organization_id}/roles",
        method: ProductMethod::Get,
        boundary: BrowserBoundary::OrganizationRoles,
    },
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
