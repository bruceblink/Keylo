//! K4 API registry coverage checks split by route policy responsibility.

#[path = "support/k4_route_registry_coverage/common.rs"]
mod common;
#[path = "support/k4_route_registry_coverage/identity_and_admin_policy.rs"]
mod identity_and_admin_policy;
#[path = "support/k4_route_registry_coverage/machine_support_and_protocol.rs"]
mod machine_support_and_protocol;
#[path = "support/k4_route_registry_coverage/protocol_policy.rs"]
mod protocol_policy;
#[path = "support/k4_route_registry_coverage/registry_declarations.rs"]
mod registry_declarations;
