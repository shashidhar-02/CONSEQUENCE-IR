//! Provenance-preserving boundary adapters for MCP, OpenAPI, and Terraform/OpenTofu.
//!
//! Adapters translate external tool or plan descriptors into provisional `Plan` IR
//! tagged strictly as `DECLARED` (MCP hints) or `INFERRED` (OpenAPI HTTP methods,
//! Terraform plan resource diffs). They never emit `OBSERVED` or `VERIFIED`.

pub mod mcp;
pub mod openapi;
pub mod terraform;

pub use mcp::from_mcp_tools;
pub use openapi::from_openapi;
pub use terraform::from_terraform_plan;
