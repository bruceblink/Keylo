pub mod browser;
pub mod installation;
mod organization_pagination;
mod organization_policy;
mod organization_routes;
mod organization_store;
pub mod registry;
mod routes;
mod session_routes;
pub mod sessions;
pub mod step_up;
mod verification;
pub use routes::routes;

#[cfg(test)]
mod browser_tests;
#[cfg(test)]
mod installation_tests;
#[cfg(test)]
mod organization_pagination_tests;
#[cfg(test)]
mod organization_policy_tests;
#[cfg(test)]
mod route_tests;
