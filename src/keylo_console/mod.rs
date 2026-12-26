pub mod browser;
pub mod installation;
pub mod registry;
mod routes;
pub mod sessions;
pub use routes::routes;

#[cfg(test)]
mod browser_tests;
#[cfg(test)]
mod installation_tests;
#[cfg(test)]
mod route_tests;
