//! `mcpgate` is a lightweight, security-first MCP gateway.
//!
//! The crate covers the configuration model, authentication providers
//! ([`NoneAuth`], [`BearerAuth`], [`OAuthProvider`], and [`BuiltinOAuthProvider`]),
//! tool filtering, upstream transports, the operator CLI helpers, and optional
//! tunnel integration.

#![forbid(unsafe_code)]

pub mod auth;
pub(crate) mod child_env;
pub mod cli;
pub mod config;
pub mod policy;
pub mod proxy;
pub mod transport;
pub mod tunnel;

pub use auth::{
    AuthError, AuthProvider, AuthorizationServerMetadata, BearerAuth, BuiltinOAuthConfig,
    BuiltinOAuthProvider, NoneAuth, OAuthProvider, Principal,
};
pub use config::{
    AuthConfig, ConfigError, DEFAULT_MAX_RESPONSE_BYTES, GatewayConfig, RouteConfig, ServerConfig,
    TransportKind,
};
pub use policy::{GlobToolPolicy, ToolPolicy};
pub use proxy::{AuditEvent, ProxyState, RouteEntry, RouteRegistry, build_router};
pub use transport::{
    DEFAULT_SOCKET_PATH, HttpTransport, JsonRpcError, JsonRpcRequest, JsonRpcResponse,
    StdioTransport, TransportError, UnixTransport, UpstreamTransport,
};
