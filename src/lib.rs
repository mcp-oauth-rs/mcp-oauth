//! OAuth 2.1 for an MCP server: the server is its own authorization server
//! and its own protected resource. Users on an allowlist of e-mail
//! addresses sign in with a single-use enrolment code an administrator gave
//! them, and every grant carries the user's address; a single-owner server
//! is an allowlist of one address. Nothing here knows about the tools the
//! server offers. The API:
//!
//! - [`Config`] and [`OAuth::new`] (validates the config, loads persisted
//!   clients, tokens and users from `state_dir`);
//! - [`Users`]: the admin API for a command-line tool (allow an address,
//!   issue an enrolment code, revoke, list), also reachable as
//!   [`OAuth::users`];
//! - [`OAuth::router`]: the well-known metadata, `/oauth/authorize` (sign-in
//!   and consent pages), `/oauth/token`, `/oauth/register`, `/oauth/revoke`;
//!   merge it into the app;
//! - [`OAuth::bearer_layer`]: protects any route; a valid token puts a
//!   [`Grant`] (client, scope, the user's address as [`Grant::subject`]) in
//!   the request extensions, anything else gets 401 with
//!   `WWW-Authenticate: Bearer resource_metadata="..."`;
//! - [`protect`] with a [`Guard`]: per-IP rate limit, ban after repeated
//!   authentication failures, body limit, timeout, concurrency cap; unknown
//!   paths are not counted as failures unless [`Limits::count_unknown_path`]
//!   says so, [`harmless_probe`]s never; with
//!   [`Limits::serve_authenticated_when_banned`], a banned IP (shared NAT)
//!   still gets the responses marked [`Authenticated`] (valid bearer token,
//!   successful token request, or the app's own [`authenticated`] marks).
//!
//! Standards: Protected Resource Metadata (RFC 9728), Authorization Server
//! Metadata (RFC 8414), Client ID Metadata Documents
//! (draft-ietf-oauth-client-id-metadata-document, MCP authorization
//! 2025-11-25: public clients, or `private_key_jwt` with RS256/PS256/ES256),
//! Dynamic Client Registration (RFC 7591: public clients, or confidential ones
//! with `client_secret_post` / `client_secret_basic`), authorization code +
//! PKCE S256 for every client (OAuth 2.1, RFC 7636), resource indicators
//! (RFC 8707, tokens bound to the MCP URL), `iss` in authorization responses
//! (RFC 9207), refresh token rotation with reuse detection, token revocation
//! (RFC 7009), loopback redirects matched port-agnostically (RFC 8252
//! section 7.3).
//!
//! ```no_run
//! use axum::{Extension, Router, routing::any};
//! use mcp_oauth_server::{Config, Grant, Guard, Limits, OAuth, Users, protect};
//!
//! # fn app() -> Result<Router, String> {
//! let oauth = OAuth::new(Config {
//!     issuer: "https://mcp.example.net".into(),
//!     mcp_path: "/mcp".into(),
//!     state_dir: "/state".into(),
//!     redirect_patterns: mcp_oauth_server::DEFAULT_REDIRECT_PATTERNS.iter().map(|s| s.to_string()).collect(),
//!     resource_name: "my-server".into(),
//!     ..Default::default()
//! })?;
//! let mcp = any(|Extension(g): Extension<Grant>| async move {
//!     format!("hello {}", g.subject.unwrap_or_default())
//! });
//! let app = Router::new()
//!     .route("/mcp", mcp.layer(oauth.bearer_layer()))
//!     .merge(oauth.router());
//! Ok(protect(app, Guard::new(Limits::default())))
//! # }
//!
//! // The admin command (`my-server enrol <address>`): print a code once.
//! # fn enrol(email: &str) -> Result<(), String> {
//! let users = Users::open("/state")?;
//! users.allow(email)?;
//! println!("{}", users.enrol_code(email)?);
//! # Ok(())
//! # }
//! ```

mod cimd;
mod guard;
mod jwt;
mod oauth;
mod users;

#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod log_tests;
#[cfg(test)]
mod sign_in_tests;
#[cfg(test)]
mod test_https;

pub use guard::{
    AuthFailures, Authenticated, Guard, Limits, Verdict, authenticated, client_ip, harmless_probe,
    protect,
};
pub use oauth::{
    ACCESS_TTL, BearerLayer, BearerService, Config, DEFAULT_REDIRECT_PATTERNS, Grant, OAuth,
    REFRESH_TTL, check_pattern,
};
pub use users::{ENROL_CODE_TTL, User, Users, normalize_email};
