//! The product router mounts only operations with an explicit browser boundary.

use axum::routing::MethodFilter;

#[derive(Clone, Copy)]
pub enum ProductMethod {
    Get,
    Post,
}

impl ProductMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::Post => "post",
        }
    }

    pub fn filter(self) -> MethodFilter {
        match self {
            Self::Get => MethodFilter::GET,
            Self::Post => MethodFilter::POST,
        }
    }
}

#[derive(Clone, Copy)]
pub enum BrowserBoundary {
    /// Public read; validates origin and preserves a live browser session.
    Bootstrap,
    /// Anonymous cookie, exact origin, CSRF and deployment credential.
    Installation,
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
];
