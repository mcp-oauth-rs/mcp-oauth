//! Client ID Metadata Documents (draft-ietf-oauth-client-id-metadata-document,
//! MCP authorization 2025-11-25): a `client_id` that is an https URL names a
//! JSON document with the client's metadata. It is fetched (5 s timeout,
//! 64 KiB max, no redirects, public IP addresses only), validated, and cached
//! in memory for an hour; on a transport error a cached copy up to a day old
//! is still used. Errors and invalid documents are never cached.
//!
//! Outgoing fetches (documents and `jwks_uri` key sets) are bounded: at most
//! [`MAX_FETCHES`] at once and [`MAX_FETCHES_PER_HOST`] per host (beyond
//! that a caller gets "unavailable" at once, nobody queues), concurrent
//! callers for the same URL share one fetch and its result, and no idle
//! connection is kept. Only URLs whose host is a DNS name are fetched, so
//! every connection goes through [`PublicOnly`]. The allowlist, when set, is
//! checked by the callers before anything is fetched.
//!
//! Every refusal (bad URL, IP address host, private address, fetch cap,
//! size, status, invalid document or key set) is logged once on stderr as
//! `oauth: client metadata from "<host>" refused: <reason>`. The reason is
//! fixed text, with the HTTP status if there is one ([`Reason`]): nothing
//! from the rest of the URL, the document or another error.

use crate::jwt::{self, Jwk};
use crate::oauth::{is_loopback, pattern_matches, uri_parts};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_DOC: usize = 64 * 1024;
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const FRESH: Duration = Duration::from_secs(3600);
const STALE_OK: Duration = Duration::from_secs(86400);
/// Minimum time between two JWKS fetches triggered by an unknown `kid`.
const JWKS_REFETCH: Duration = Duration::from_secs(60);
const MAX_ENTRIES: usize = 256;
const MAX_REDIRECT_URIS: usize = 64;
const MAX_URL: usize = 512;
/// Longest DNS name: the log shows no more of a host ([`log_host`]).
const MAX_HOST: usize = 253;
/// Outgoing fetches at once, documents and key sets together.
pub const MAX_FETCHES: usize = 8;
/// Outgoing fetches at once to one host (claude.ai serves two documents).
pub const MAX_FETCHES_PER_HOST: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AuthMethod {
    None,
    PrivateKeyJwt,
}

/// A validated Client ID Metadata Document.
#[derive(Clone, Debug, PartialEq)]
pub struct ClientDoc {
    pub client_id: String,
    pub client_name: Option<String>,
    /// The document's redirect URIs that the redirect patterns allow.
    pub redirect_uris: Vec<String>,
    /// Token endpoint authentication the client may use here.
    pub auth_methods: Vec<AuthMethod>,
    pub jwks: Option<Vec<Jwk>>,
    pub jwks_uri: Option<String>,
}

impl ClientDoc {
    pub fn allows(&self, m: AuthMethod) -> bool {
        self.auth_methods.contains(&m)
    }
}

/// Why a URL, document or key set is refused, once for the log and once for
/// the HTTP response (`Display`).
#[derive(Clone, Debug, PartialEq)]
pub struct Reason {
    /// Fixed text.
    log: &'static str,
    /// The HTTP status after `log`, if it is the reason.
    status: Option<u16>,
    /// For the response only, never the log: it may have text from the
    /// document, the server or an error of the HTTP client.
    text: String,
}

impl Reason {
    fn new(log: &'static str, text: String) -> Self {
        Reason {
            log,
            status: None,
            text,
        }
    }

    /// The host did not answer 200.
    fn status(status: u16, text: String) -> Self {
        Reason {
            log: "HTTP status",
            status: Some(status),
            text,
        }
    }
}

/// A fixed text, the same in the log and the response.
impl From<&'static str> for Reason {
    fn from(s: &'static str) -> Self {
        Reason::new(s, s.into())
    }
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum CimdError {
    /// Network trouble or a server error at the client: try again later.
    Unavailable(Reason),
    /// The URL or the document is not acceptable.
    Invalid(Reason),
}

impl CimdError {
    fn reason(&self) -> &Reason {
        match self {
            CimdError::Unavailable(r) | CimdError::Invalid(r) => r,
        }
    }
}

impl std::fmt::Display for CimdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.reason().fmt(f)
    }
}

/// A client identifier URL (draft section 3): https, a host name (no IP
/// literal, no userinfo), a path, no dot segments, no fragment.
/// The error says why `u` is not one.
pub fn check_url(u: &str) -> Result<(), &'static str> {
    if u.len() > MAX_URL {
        return Err("too long");
    }
    let Some(p) = uri_parts(u) else {
        return Err("not an absolute URL without userinfo, fragment or spaces");
    };
    if p.scheme != "https" {
        return Err("must be https");
    }
    if dns_host(u).is_none() || is_loopback(p.host) || !p.host.contains('.') {
        return Err("host must be a public DNS name");
    }
    if p.port
        .is_some_and(|x| x.is_empty() || x.len() > 5 || !x.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("bad port");
    }
    if !p.rest.starts_with('/') {
        return Err("needs a path");
    }
    let path = p.rest.split('?').next().unwrap_or("");
    let lower = path.to_ascii_lowercase();
    if path.split('/').any(|s| s == "." || s == "..") || lower.contains("%2e") {
        return Err("no dot segments");
    }
    Ok(())
}

/// The host of `u` as the HTTP client reads it, if it is a DNS name. The
/// client connects to an IP address host directly, without the resolver,
/// and the URL parser (WHATWG) reads many spellings as one: `127.1`,
/// `0x7f.0.0.1`, `0177.0.0.1`, `%31%32%37.0.0.1`, `169.254.169.254.`,
/// full-width digits. Asking that parser is the only check that agrees with
/// what gets connected.
fn dns_host(u: &str) -> Option<String> {
    reqwest::Url::parse(u).ok()?.domain().map(String::from)
}

/// The host of `u` as written.
fn url_host(u: &str) -> &str {
    uri_parts(u).map_or("(no host)", |p| p.host)
}

/// The host of `u` for the log, cut to [`MAX_HOST`] bytes. Anyone may have
/// sent it: always log it escaped (`{:?}`).
pub(crate) fn log_host(u: &str) -> &str {
    let h = url_host(u);
    &h[..h.floor_char_boundary(MAX_HOST)]
}

/// The log line of a refused client metadata document or key set: its host
/// and the fixed text of the [`Reason`].
fn refusal_line(url: &str, e: &CimdError) -> String {
    let Reason { log, status, .. } = e.reason();
    let status = status.map(|s| format!(" {s}")).unwrap_or_default();
    format!(
        "oauth: client metadata from {:?} refused: {log}{status}",
        log_host(url)
    )
}

fn log_refusal(url: &str, e: &CimdError) {
    eprintln!("{}", refusal_line(url, e));
}

/// RFC 6890 special-purpose addresses are refused (SSRF, draft section 8.6).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => public_v4(a),
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return public_v4(v4);
            }
            let s = a.segments();
            // Global unicast 2000::/3 only, minus 2001::/23 (IETF protocol
            // assignments, Teredo), 2001:db8::/32 (documentation), 2002::/16 (6to4).
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && s[1] < 0x0200)
                && !(s[0] == 0x2001 && s[1] == 0x0db8)
                && s[0] != 0x2002
        }
    }
}

fn public_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    !(o[0] == 0
        || o[0] == 10
        || o[0] == 127
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 224)
}

/// DNS resolver that drops special-purpose addresses, so a public name
/// pointing at a private address is not fetched either. The client connects
/// only to the addresses it returns: the check holds for the address
/// actually connected (no DNS rebinding window), for every URL whose host is
/// a DNS name ([`dns_host`]), and there are no redirects to follow.
pub(crate) struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|a| is_public_ip(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err(format!("{host} has no public address").into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn sanitize_name(n: &str) -> Option<String> {
    let n: String = n.chars().filter(|c| !c.is_control()).take(100).collect();
    let n = n.trim();
    (!n.is_empty()).then(|| n.to_string())
}

/// Validate a fetched document for `url` (draft sections 4 and 4.1, MCP
/// 2025-11-25): JSON object whose `client_id` is exactly `url`, no client
/// secret, `redirect_uris` filtered by the redirect patterns, token endpoint
/// authentication `none` and/or `private_key_jwt` (the plural
/// `token_endpoint_auth_methods_supported`, else the singular
/// `token_endpoint_auth_method`, else `none`).
pub fn parse_doc(url: &str, body: &[u8], patterns: &[String]) -> Result<ClientDoc, Reason> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|e| {
        Reason::new(
            "client metadata is not JSON",
            format!("client metadata is not JSON: {e}"),
        )
    })?;
    let m = v
        .as_object()
        .ok_or("client metadata is not a JSON object")?;
    if m.get("client_id").and_then(|c| c.as_str()) != Some(url) {
        return Err("client metadata client_id differs from its URL".into());
    }
    if m.contains_key("client_secret") || m.contains_key("client_secret_expires_at") {
        return Err("client metadata must not contain a client secret".into());
    }
    let strings = |k: &str| -> Result<Option<Vec<String>>, Reason> {
        match m.get(k) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::Array(a)) => a
                .iter()
                .map(|x| x.as_str().map(String::from))
                .collect::<Option<Vec<_>>>()
                .map(Some)
                .ok_or_else(|| {
                    Reason::new(
                        "a client metadata list must be strings",
                        format!("client metadata {k} must be strings"),
                    )
                }),
            Some(_) => Err(Reason::new(
                "a client metadata list must be an array",
                format!("client metadata {k} must be an array"),
            )),
        }
    };
    let uris = strings("redirect_uris")?.unwrap_or_default();
    if uris.is_empty() || uris.len() > MAX_REDIRECT_URIS {
        return Err("client metadata needs 1 to 64 redirect_uris".into());
    }
    let redirect_uris: Vec<String> = uris
        .into_iter()
        .filter(|u| u.len() <= MAX_URL && patterns.iter().any(|p| pattern_matches(p, u)))
        .collect();
    if redirect_uris.is_empty() {
        return Err("none of the client's redirect_uris is allowed on this server".into());
    }
    if let Some(g) = strings("grant_types")?
        && !g.iter().any(|g| g == "authorization_code")
    {
        return Err("client metadata grant_types lacks authorization_code".into());
    }
    if let Some(r) = strings("response_types")?
        && !r.iter().any(|r| r == "code")
    {
        return Err("client metadata response_types lacks code".into());
    }
    let shared_secret = |s: &str| s.starts_with("client_secret") || s == "tls_client_auth";
    let single = m.get("token_endpoint_auth_method").and_then(|s| s.as_str());
    if single.is_some_and(|s| s.starts_with("client_secret")) {
        return Err(
            "client metadata must not use a shared-secret token_endpoint_auth_method".into(),
        );
    }
    let declared: Vec<String> = match strings("token_endpoint_auth_methods_supported")? {
        Some(v) if !v.is_empty() => v,
        _ => vec![single.unwrap_or("none").to_string()],
    };
    let jwks = m
        .get("jwks")
        .and_then(jwt::parse_jwks)
        .filter(|k| !k.is_empty());
    let jwks_uri = m
        .get("jwks_uri")
        .and_then(|u| u.as_str())
        .filter(|u| check_url(u).is_ok())
        .map(String::from);
    let mut auth_methods = Vec::new();
    for d in declared.iter().filter(|d| !shared_secret(d)) {
        let am = match d.as_str() {
            "none" => AuthMethod::None,
            "private_key_jwt" if jwks.is_some() || jwks_uri.is_some() => AuthMethod::PrivateKeyJwt,
            _ => continue,
        };
        if !auth_methods.contains(&am) {
            auth_methods.push(am);
        }
    }
    if auth_methods.is_empty() {
        return Err(Reason::new(
            "client metadata offers no usable token_endpoint_auth_method",
            format!(
                "client metadata offers no usable token_endpoint_auth_method ({}); supported: none, private_key_jwt with jwks or jwks_uri",
                declared.join(", ")
            ),
        ));
    }
    Ok(ClientDoc {
        client_id: url.to_string(),
        client_name: m
            .get("client_name")
            .and_then(|n| n.as_str())
            .and_then(sanitize_name),
        redirect_uris,
        auth_methods,
        jwks,
        jwks_uri,
    })
}

/// The production HTTP client (5 s timeouts, no redirects, https only, no
/// proxy, no idle connections) with `resolver`; tests add their own root
/// certificate and a resolver for a local server.
fn http_client(
    resolver: impl reqwest::dns::Resolve + 'static,
    #[cfg(test)] roots: Option<reqwest::Certificate>,
) -> Result<reqwest::Client, String> {
    let b = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .connect_timeout(FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(true)
        .no_proxy()
        // Fetches are rare (cached an hour): an idle connection kept per
        // host would only be memory an attacker can multiply.
        .pool_max_idle_per_host(0)
        .dns_resolver(std::sync::Arc::new(resolver))
        .user_agent(concat!(
            env!("CARGO_PKG_NAME"),
            "/",
            env!("CARGO_PKG_VERSION")
        ));
    #[cfg(test)]
    let b = match roots {
        Some(c) => b.tls_certs_only([c]),
        None => b,
    };
    b.build().map_err(|e| format!("CIMD HTTP client: {e}"))
}

/// One fetch in progress, shared by everyone asking for the same URL.
type Shared = Arc<tokio::sync::OnceCell<Result<Arc<Vec<u8>>, CimdError>>>;

enum Fetcher {
    Http(reqwest::Client),
    /// Tests: URL -> (status, body).
    #[cfg(test)]
    Static(Mutex<HashMap<String, (u16, Vec<u8>)>>),
}

impl Fetcher {
    /// Fetch `url` of `host`. Errors name the host, never the URL.
    async fn get(&self, url: &str, host: &str) -> Result<Vec<u8>, CimdError> {
        match self {
            Fetcher::Http(c) => {
                let unavailable = |e: reqwest::Error| {
                    let log = if e.is_timeout() {
                        "timeout"
                    } else if e.is_dns() {
                        "DNS error or no public address"
                    } else if e.is_connect() {
                        "cannot connect"
                    } else if e.is_builder() {
                        "URL refused by the HTTP client"
                    } else {
                        "broken HTTP response"
                    };
                    let e = e.without_url();
                    let mut msg = format!("cannot fetch from {host}: {e}");
                    let mut src = std::error::Error::source(&e);
                    while let Some(s) = src {
                        msg.push_str(&format!(": {s}"));
                        src = s.source();
                    }
                    CimdError::Unavailable(Reason::new(log, msg))
                };
                let mut r = c
                    .get(url)
                    .header(reqwest::header::ACCEPT, "application/json")
                    .send()
                    .await
                    .map_err(unavailable)?;
                let st = r.status();
                if st.is_server_error() {
                    let why = Reason::status(st.as_u16(), format!("{host} answered {st}"));
                    return Err(CimdError::Unavailable(why));
                }
                if st != reqwest::StatusCode::OK {
                    let text = format!("{host} answered {st}, not 200");
                    return Err(CimdError::Invalid(Reason::status(st.as_u16(), text)));
                }
                if r.content_length().is_some_and(|n| n > MAX_DOC as u64) {
                    return Err(too_large(host));
                }
                let mut body = Vec::new();
                while let Some(chunk) = r.chunk().await.map_err(unavailable)? {
                    if body.len() + chunk.len() > MAX_DOC {
                        return Err(too_large(host));
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(body)
            }
            #[cfg(test)]
            Fetcher::Static(m) => match m.lock().unwrap().get(url).cloned() {
                Some((200, b)) if b.len() <= MAX_DOC => Ok(b),
                Some((200, _)) => Err(too_large(host)),
                Some((s, _)) if s >= 500 => Err(CimdError::Unavailable(Reason::status(
                    s,
                    format!("{host} answered {s}"),
                ))),
                Some((s, _)) => Err(CimdError::Invalid(Reason::status(
                    s,
                    format!("{host} answered {s}, not 200"),
                ))),
                None => Err(CimdError::Unavailable(Reason::new(
                    "cannot connect",
                    format!("cannot fetch from {host}"),
                ))),
            },
        }
    }
}

fn too_large(host: &str) -> CimdError {
    CimdError::Invalid(Reason::new(
        "document is larger than 64 KiB",
        format!("document at {host} is larger than 64 KiB"),
    ))
}

/// One of the [`MAX_FETCHES_PER_HOST`] fetch slots of `host`, given back on
/// drop.
struct HostSlot<'a> {
    cimd: &'a Cimd,
    host: String,
}

impl<'a> HostSlot<'a> {
    fn take(cimd: &'a Cimd, host: String) -> Option<Self> {
        let mut m = cimd.per_host.lock().expect("cimd per-host lock");
        let n = m.entry(host.clone()).or_default();
        if *n >= MAX_FETCHES_PER_HOST {
            return None;
        }
        *n += 1;
        Some(HostSlot { cimd, host })
    }
}

impl Drop for HostSlot<'_> {
    fn drop(&mut self) {
        let mut m = self.cimd.per_host.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.host) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.host);
            }
        }
    }
}

/// Drops the shared fetch of `url` once it is done or nobody waits for it
/// any more (cancelled requests included), so the map holds only fetches in
/// progress.
struct Leave<'a> {
    cimd: &'a Cimd,
    url: &'a str,
    shared: Shared,
}

impl Drop for Leave<'_> {
    fn drop(&mut self) {
        let mut m = self.cimd.inflight.lock().unwrap_or_else(|e| e.into_inner());
        // Clones are only made under this lock: map + this one = nobody else.
        if m.get(self.url).is_some_and(|s| {
            Arc::ptr_eq(s, &self.shared)
                && (s.initialized() || Arc::strong_count(&self.shared) <= 2)
        }) {
            m.remove(self.url);
        }
    }
}

struct Entry {
    doc: Arc<ClientDoc>,
    fetched: Instant,
    /// Keys from `jwks_uri` and when they were fetched.
    keys: Option<(Arc<Vec<Jwk>>, Instant)>,
}

pub struct Cimd {
    fetcher: Fetcher,
    patterns: Vec<String>,
    cache: Mutex<HashMap<String, Entry>>,
    /// Bounds the outgoing fetches ([`MAX_FETCHES`]).
    fetch_slots: tokio::sync::Semaphore,
    /// Host -> fetches in progress ([`MAX_FETCHES_PER_HOST`]).
    per_host: Mutex<HashMap<String, usize>>,
    /// URL -> fetch in progress.
    inflight: Mutex<HashMap<String, Shared>>,
}

impl Cimd {
    pub fn new(patterns: Vec<String>) -> Result<Self, String> {
        #[cfg(not(test))]
        let client = http_client(PublicOnly)?;
        #[cfg(test)]
        let client = http_client(PublicOnly, None)?;
        Ok(Self::with_fetcher(Fetcher::Http(client), patterns))
    }

    fn with_fetcher(fetcher: Fetcher, patterns: Vec<String>) -> Self {
        Self {
            fetcher,
            patterns,
            cache: Mutex::new(HashMap::new()),
            fetch_slots: tokio::sync::Semaphore::new(MAX_FETCHES),
            per_host: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
        }
    }

    #[cfg(test)]
    pub fn new_static(patterns: Vec<String>) -> Self {
        Self::with_fetcher(Fetcher::Static(Mutex::new(HashMap::new())), patterns)
    }

    /// Tests: the production HTTP fetcher, but resolving every name to
    /// `resolver` and trusting only `ca` (a local HTTPS server).
    #[cfg(test)]
    pub fn new_http_for_tests(
        patterns: Vec<String>,
        resolver: impl reqwest::dns::Resolve + 'static,
        ca: reqwest::Certificate,
    ) -> Self {
        let client = http_client(resolver, Some(ca)).expect("test HTTP client");
        Self::with_fetcher(Fetcher::Http(client), patterns)
    }

    /// Fetch `url`: one fetch per URL at a time (concurrent callers get its
    /// result), at most [`MAX_FETCHES`] fetches at once and
    /// [`MAX_FETCHES_PER_HOST`] per host; beyond that, "unavailable" at once.
    /// Only a DNS name host is fetched (see [`dns_host`]). A refusal is
    /// logged once, by host (see [`log_refusal`]).
    async fn fetch(&self, url: &str) -> Result<Arc<Vec<u8>>, CimdError> {
        let Some(host) = dns_host(url) else {
            let e = CimdError::Invalid("not fetching: host must be a public DNS name".into());
            log_refusal(url, &e);
            return Err(e);
        };
        let leave = Leave {
            cimd: self,
            url,
            shared: {
                let mut m = self.inflight.lock().expect("cimd inflight lock");
                m.entry(url.to_string()).or_default().clone()
            },
        };
        leave
            .shared
            .get_or_init(|| async {
                let r = self.fetch_now(url, &host).await;
                if let Err(e) = &r {
                    log_refusal(url, e);
                }
                r
            })
            .await
            .clone()
    }

    /// One fetch of `url` (host `host`) in a free per-host and global slot.
    async fn fetch_now(&self, url: &str, host: &str) -> Result<Arc<Vec<u8>>, CimdError> {
        let Some(_host_slot) = HostSlot::take(self, host.to_string()) else {
            return Err(CimdError::Unavailable(Reason::new(
                "too many fetches from this host in progress",
                format!("not fetching: {MAX_FETCHES_PER_HOST} fetches from {host} in progress"),
            )));
        };
        let Ok(_slot) = self.fetch_slots.try_acquire() else {
            return Err(CimdError::Unavailable(Reason::new(
                "too many fetches in progress",
                format!(
                    "not fetching from {host}: {MAX_FETCHES} client metadata fetches in progress"
                ),
            )));
        };
        self.fetcher.get(url, host).await.map(Arc::new)
    }

    /// Tests: serve `body` with `status` at `url`.
    #[cfg(test)]
    pub fn serve(&self, url: &str, status: u16, body: &[u8]) {
        let Fetcher::Static(m) = &self.fetcher else {
            panic!("not a static fetcher")
        };
        m.lock()
            .unwrap()
            .insert(url.into(), (status, body.to_vec()));
    }

    /// Tests: age every cache entry by `d`.
    #[cfg(test)]
    pub fn age(&self, d: Duration) {
        for e in self.cache.lock().unwrap().values_mut() {
            e.fetched -= d;
            if let Some((_, t)) = &mut e.keys {
                *t -= d;
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.cache.lock().expect("cimd cache lock")
    }

    /// The validated document at `url` (from the cache if fresh). Every
    /// refusal is logged once, by host (see [`log_refusal`]).
    pub async fn get(&self, url: &str) -> Result<Arc<ClientDoc>, CimdError> {
        if let Err(why) = check_url(url) {
            let text = format!("client_id URL: {why}");
            let e = CimdError::Invalid(Reason::new("bad client_id URL", text));
            log_refusal(url, &e);
            return Err(e);
        }
        let now = Instant::now();
        let stale = match self.lock().get(url) {
            Some(e) if now.duration_since(e.fetched) < FRESH => return Ok(e.doc.clone()),
            Some(e) if now.duration_since(e.fetched) < STALE_OK => Some(e.doc.clone()),
            _ => None,
        };
        let body = match self.fetch(url).await {
            Ok(b) => b,
            Err(CimdError::Unavailable(e)) => {
                return match stale {
                    Some(d) => {
                        eprintln!(
                            "oauth: using the cached client metadata of {:?}",
                            log_host(url)
                        );
                        Ok(d)
                    }
                    None => Err(CimdError::Unavailable(e)),
                };
            }
            Err(e) => {
                self.lock().remove(url);
                return Err(e);
            }
        };
        match parse_doc(url, &body, &self.patterns) {
            Ok(doc) => {
                let doc = Arc::new(doc);
                let mut c = self.lock();
                let keys = c
                    .remove(url)
                    .filter(|e| e.doc.jwks_uri == doc.jwks_uri)
                    .and_then(|e| e.keys);
                if c.len() >= MAX_ENTRIES
                    && let Some(oldest) = c
                        .iter()
                        .min_by_key(|(_, e)| e.fetched)
                        .map(|(k, _)| k.clone())
                {
                    c.remove(&oldest);
                }
                c.insert(
                    url.to_string(),
                    Entry {
                        doc: doc.clone(),
                        fetched: Instant::now(),
                        keys,
                    },
                );
                Ok(doc)
            }
            Err(e) => {
                self.lock().remove(url);
                let e = CimdError::Invalid(e);
                log_refusal(url, &e);
                Err(e)
            }
        }
    }

    /// Public keys of `doc`: inline `jwks`, else `jwks_uri` (cached an hour;
    /// `refresh` refetches, at most once a minute, after an unknown `kid`).
    pub async fn keys(&self, doc: &ClientDoc, refresh: bool) -> Result<Arc<Vec<Jwk>>, CimdError> {
        if let Some(k) = &doc.jwks {
            return Ok(Arc::new(k.clone()));
        }
        let Some(uri) = doc.jwks_uri.as_deref() else {
            let e = CimdError::Invalid("client metadata has no jwks or jwks_uri".into());
            log_refusal(&doc.client_id, &e);
            return Err(e);
        };
        let now = Instant::now();
        if let Some((k, t)) = self.lock().get(&doc.client_id).and_then(|e| e.keys.clone()) {
            let age = now.duration_since(t);
            if age < FRESH && (!refresh || age < JWKS_REFETCH) {
                return Ok(k);
            }
        }
        let body = self.fetch(uri).await?;
        let Some(keys) = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .as_ref()
            .and_then(jwt::parse_jwks)
        else {
            let e = CimdError::Invalid(Reason::new(
                "jwks_uri is not a JWK Set",
                format!("jwks_uri at {} is not a JWK Set", url_host(uri)),
            ));
            log_refusal(uri, &e);
            return Err(e);
        };
        let keys = Arc::new(keys);
        if let Some(e) = self.lock().get_mut(&doc.client_id) {
            e.keys = Some((keys.clone(), Instant::now()));
        }
        Ok(keys)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::oauth::DEFAULT_REDIRECT_PATTERNS;

    pub(crate) const CLAUDE: &str = "https://claude.ai/oauth/mcp-oauth-client-metadata";
    pub(crate) const CLAUDE_CODE: &str = "https://claude.ai/oauth/claude-code-client-metadata";
    pub(crate) const CHATGPT: &str = "https://chatgpt.com/oauth/client.json";

    /// The published documents, as fetched on 2026-10-18.
    pub(crate) const CLAUDE_DOC: &str = r#"{"client_id":"https://claude.ai/oauth/mcp-oauth-client-metadata","client_name":"Claude","client_uri":"https://claude.ai","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"grant_types":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],"response_types":["code"],"token_endpoint_auth_method":"none"}"#;
    pub(crate) const CLAUDE_CODE_DOC: &str = r#"{"client_id":"https://claude.ai/oauth/claude-code-client-metadata","client_name":"Claude Code","client_uri":"https://claude.ai","redirect_uris":["http://localhost/callback","http://127.0.0.1/callback"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}"#;
    pub(crate) const CHATGPT_DOC: &str = r#"{"client_id":"https://chatgpt.com/oauth/client.json","client_uri":"https://chatgpt.com/","redirect_uris":["https://chatgpt.com/connector_platform_oauth_redirect"],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_methods_supported":["none","private_key_jwt"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"client_name":"ChatGPT","logo_uri":"https://persistent.oaistatic.com/sonic/misc/openai-logo.png","token_endpoint_auth_signing_alg":"RS256","jwks_uri":"https://chatgpt.com/oauth/jwks.json"}"#;

    fn patterns() -> Vec<String> {
        DEFAULT_REDIRECT_PATTERNS
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    #[test]
    fn vendor_documents_validate() {
        let p = patterns();
        let c = parse_doc(CLAUDE, CLAUDE_DOC.as_bytes(), &p).unwrap();
        assert_eq!(c.client_name.as_deref(), Some("Claude"));
        assert_eq!(c.redirect_uris, ["https://claude.ai/api/mcp/auth_callback"]);
        assert_eq!(
            c.auth_methods,
            [AuthMethod::None],
            "extra jwt-bearer grant ignored"
        );
        let cc = parse_doc(CLAUDE_CODE, CLAUDE_CODE_DOC.as_bytes(), &p).unwrap();
        assert_eq!(cc.redirect_uris.len(), 2);
        let g = parse_doc(CHATGPT, CHATGPT_DOC.as_bytes(), &p).unwrap();
        assert_eq!(
            g.auth_methods,
            [AuthMethod::None, AuthMethod::PrivateKeyJwt]
        );
        assert_eq!(
            g.jwks_uri.as_deref(),
            Some("https://chatgpt.com/oauth/jwks.json")
        );
        assert_eq!(
            g.redirect_uris,
            ["https://chatgpt.com/connector_platform_oauth_redirect"]
        );
    }

    #[test]
    fn document_rules() {
        let p = patterns();
        let u = "https://app.example/client.json";
        let doc = |extra: &str| {
            format!(
                r#"{{"client_id":"{u}","client_name":"App","redirect_uris":["https://claude.ai/api/mcp/auth_callback","https://evil.example/cb"]{extra}}}"#
            )
        };
        let ok = parse_doc(u, doc("").as_bytes(), &p).unwrap();
        assert_eq!(
            ok.redirect_uris,
            ["https://claude.ai/api/mcp/auth_callback"],
            "patterns filter"
        );
        assert_eq!(ok.auth_methods, [AuthMethod::None], "default none");
        let err = |extra: &str| {
            let r = parse_doc(u, doc(extra).as_bytes(), &p).unwrap_err();
            r.to_string()
        };
        assert!(err(r#","client_secret":"s""#).contains("secret"));
        assert!(
            err(r#","token_endpoint_auth_method":"client_secret_basic""#).contains("shared-secret")
        );
        assert!(
            err(r#","token_endpoint_auth_method":"private_key_jwt""#).contains("no usable"),
            "pkjwt without keys"
        );
        assert!(err(r#","token_endpoint_auth_method":"tls_client_auth""#).contains("no usable"));
        assert!(err(r#","grant_types":["client_credentials"]"#).contains("authorization_code"));
        assert!(err(r#","response_types":["token"]"#).contains("code"));
        assert!(err(r#","grant_types":"authorization_code""#).contains("array"));
        let jwks = r#","token_endpoint_auth_method":"private_key_jwt","jwks":{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}"#;
        assert_eq!(
            parse_doc(u, doc(jwks).as_bytes(), &p).unwrap().auth_methods,
            [AuthMethod::PrivateKeyJwt]
        );
        let insecure_jwks = r#","token_endpoint_auth_method":"private_key_jwt","jwks_uri":"http://app.example/jwks""#;
        assert!(parse_doc(u, doc(insecure_jwks).as_bytes(), &p).is_err());
        let metadata_jwks = r#","token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://169.254.169.254./jwks""#;
        assert!(parse_doc(u, doc(metadata_jwks).as_bytes(), &p).is_err());
        assert!(
            parse_doc("https://app.example/other.json", doc("").as_bytes(), &p)
                .unwrap_err()
                .text
                .contains("differs")
        );
        assert!(parse_doc(u, b"[1]", &p).is_err());
        assert!(parse_doc(u, b"nope", &p).is_err());
        let no_allowed =
            format!(r#"{{"client_id":"{u}","redirect_uris":["https://evil.example/cb"]}}"#);
        assert!(
            parse_doc(u, no_allowed.as_bytes(), &p)
                .unwrap_err()
                .text
                .contains("redirect_uris")
        );
        let ctrl = format!(
            r#"{{"client_id":"{u}","client_name":"  A\u0007B  ","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}}"#
        );
        assert_eq!(
            parse_doc(u, ctrl.as_bytes(), &p)
                .unwrap()
                .client_name
                .as_deref(),
            Some("AB")
        );
    }

    #[test]
    fn client_id_urls() {
        for ok in [
            CLAUDE,
            CLAUDE_CODE,
            CHATGPT,
            "https://a.example:8443/c?x=1",
            "https://a.example/",
        ] {
            assert_eq!(check_url(ok), Ok(()), "{ok}");
        }
        for bad in [
            "http://a.example/c",
            "https://a.example",
            "https://u@a.example/c",
            "https://a.example/c#f",
            "https://a.example/./c",
            "https://a.example/x/../c",
            "https://a.example/%2E%2E/c",
            "https://127.0.0.1/c",
            "https://[::1]/c",
            "https://10.0.0.1/c",
            "https://192.168.1.1/c",
            "https://169.254.169.254/c",
            // IPv4 spellings the HTTP client reads as an address (and would
            // connect to without the resolver).
            "https://127.1/c",
            "https://10.1/c",
            "https://0x7f.0.0.1/c",
            "https://0177.0.0.1/c",
            "https://%31%32%37.0.0.1/c",
            "https://169.254.169.254./c",
            "https://\u{ff11}\u{ff12}\u{ff17}.\u{ff10}.\u{ff10}.\u{ff11}/c",
            "https://[::ffff:7f00:1]/c",
            "https://localhost/c",
            "https://intranet/c",
            "https://a.example:x/c",
            "https://a.example/c d",
            "ftp://a.example/c",
            "abc",
        ] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
        assert!(check_url(&format!("https://a.example/{}", "x".repeat(600))).is_err());
    }

    #[test]
    fn special_purpose_addresses() {
        for ip in [
            "0.1.2.3",
            "10.1.1.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "2002::1",
            "100::1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        // Public unicast addresses have to be real ones: the documentation
        // ranges are special-purpose and refused above. Well-known anycast
        // resolvers, cloud addresses (160.79.104.10 is claude.ai, where the
        // Claude documents live), and the first address past 172.16.0.0/12.
        for ip in [
            "1.1.1.1",
            "160.79.104.10",
            "20.170.184.1",
            "172.32.0.1",
            "2606:4700::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn cache_errors_and_stale_copies() {
        let c = Cimd::new_static(patterns());
        c.serve(CLAUDE, 200, CLAUDE_DOC.as_bytes());
        let d = c.get(CLAUDE).await.unwrap();
        assert_eq!(d.client_name.as_deref(), Some("Claude"));
        // Cached: a broken origin does not matter within the hour.
        c.serve(CLAUDE, 500, b"");
        assert_eq!(c.get(CLAUDE).await.unwrap(), d);
        // After an hour, a server error falls back to the cached copy...
        c.age(Duration::from_secs(3700));
        assert_eq!(c.get(CLAUDE).await.unwrap(), d);
        // ...but not after a day.
        c.age(Duration::from_secs(86400));
        assert!(matches!(
            c.get(CLAUDE).await,
            Err(CimdError::Unavailable(_))
        ));
        // An invalid document evicts the entry and is not cached.
        c.serve(CLAUDE, 200, CLAUDE_DOC.as_bytes());
        c.get(CLAUDE).await.unwrap();
        c.age(Duration::from_secs(3700));
        c.serve(CLAUDE, 200, CHATGPT_DOC.as_bytes());
        assert!(matches!(c.get(CLAUDE).await, Err(CimdError::Invalid(_))));
        c.serve(CLAUDE, 503, b"");
        assert!(
            matches!(c.get(CLAUDE).await, Err(CimdError::Unavailable(_))),
            "invalid document left no stale copy"
        );
        c.serve(CLAUDE, 404, b"");
        assert!(matches!(c.get(CLAUDE).await, Err(CimdError::Invalid(_))));
        c.serve(CLAUDE, 200, &vec![b' '; MAX_DOC + 1]);
        assert!(matches!(c.get(CLAUDE).await, Err(CimdError::Invalid(_))));
        assert!(matches!(
            c.get("https://10.0.0.1/c").await,
            Err(CimdError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn jwks_uri_cache_and_refetch() {
        let c = Cimd::new_static(patterns());
        c.serve(CHATGPT, 200, CHATGPT_DOC.as_bytes());
        let d = c.get(CHATGPT).await.unwrap();
        let k1 = r#"{"keys":[{"kty":"RSA","kid":"a","n":"AQAB","e":"AQAB"}]}"#;
        let k2 = r#"{"keys":[{"kty":"RSA","kid":"b","n":"AQAB","e":"AQAB"}]}"#;
        c.serve("https://chatgpt.com/oauth/jwks.json", 200, k1.as_bytes());
        assert_eq!(
            c.keys(&d, false).await.unwrap()[0].kid.as_deref(),
            Some("a")
        );
        c.serve("https://chatgpt.com/oauth/jwks.json", 200, k2.as_bytes());
        assert_eq!(
            c.keys(&d, false).await.unwrap()[0].kid.as_deref(),
            Some("a"),
            "cached"
        );
        assert_eq!(
            c.keys(&d, true).await.unwrap()[0].kid.as_deref(),
            Some("a"),
            "refetch throttled"
        );
        c.age(Duration::from_secs(61));
        assert_eq!(
            c.keys(&d, true).await.unwrap()[0].kid.as_deref(),
            Some("b"),
            "rotated"
        );
        c.serve("https://chatgpt.com/oauth/jwks.json", 200, b"{}");
        c.age(Duration::from_secs(3601));
        assert!(c.keys(&d, false).await.is_err(), "not a JWK set");
    }

    /// Fetches the real vendor documents through the production fetcher
    /// (network): `cargo test -- --ignored live_vendor_documents`.
    use crate::test_https::{LocalResolver, Route, Server, ca};

    async fn http(patterns: Vec<String>) -> (Server, Cimd) {
        let srv = Server::start().await;
        (srv, Cimd::new_http_for_tests(patterns, LocalResolver, ca()))
    }

    fn doc_for(url: &str) -> String {
        CLAUDE_DOC.replace(CLAUDE, url)
    }

    /// The line of a refusal has the host and a fixed text, also for the two
    /// refusals that no request can cause (`src/log_tests.rs` has the
    /// others): a fetch or keys of a document that the checks before refuse.
    #[tokio::test]
    async fn refusal_lines() {
        let (srv, c) = http(patterns()).await;
        let secret = "/s3cret-path?q=s3cret";
        let mut big = Vec::new();
        big.resize(MAX_DOC + 1, b' ');
        srv.route(secret, Route::json("{}"));
        let mut refusals = Vec::new();
        let bad = "bad client_id URL";
        for (url, why) in [
            (format!("http://a.cimd.test{secret}"), bad),
            (format!("https://10.0.0.1{secret}"), bad),
            (format!("https://0x7f.0.0.1:{}{secret}", srv.port), bad),
            (
                format!("https://other.example{secret}"),
                "DNS error or no public address",
            ),
            (
                srv.url("a", secret),
                "client metadata client_id differs from its URL",
            ),
        ] {
            refusals.push((url.clone(), c.get(&url).await.unwrap_err(), why));
        }
        for (status, body, why) in [
            (404, Vec::new(), "HTTP status 404"),
            (503, Vec::new(), "HTTP status 503"),
            (200, big, "document is larger than 64 KiB"),
        ] {
            srv.route(
                secret,
                Route {
                    status,
                    content_length: true,
                    ..Route::json(body)
                },
            );
            let url = srv.url(&format!("s{status}"), secret);
            refusals.push((url.clone(), c.get(&url).await.unwrap_err(), why));
        }
        let page = srv.url("k", "/doc");
        let jwks = srv.url("k", secret);
        srv.route(
            "/doc",
            Route::json(
                CHATGPT_DOC
                    .replace(CHATGPT, &page)
                    .replace("https://chatgpt.com/oauth/jwks.json", &jwks),
            ),
        );
        srv.route(secret, Route::json("{}"));
        let d = c.get(&page).await.unwrap();
        let e = c.keys(&d, false).await.unwrap_err();
        refusals.push((jwks.clone(), e, "jwks_uri is not a JWK Set"));
        let no_keys = ClientDoc {
            jwks_uri: None,
            ..(*d).clone()
        };
        let e = c.keys(&no_keys, false).await.unwrap_err();
        let why = "client metadata has no jwks or jwks_uri";
        refusals.push((page.clone(), e, why));
        let ip = format!("https://127.1{secret}");
        let e = c.fetch(&ip).await.unwrap_err();
        let why = "not fetching: host must be a public DNS name";
        refusals.push((ip, e, why));
        assert_eq!(refusals.len(), 11);
        for (url, e, why) in &refusals {
            let host = url_host(url);
            assert_eq!(
                refusal_line(url, e),
                format!("oauth: client metadata from \"{host}\" refused: {why}")
            );
        }
    }

    /// The production HTTP client against a local HTTPS server: 64 KiB cap
    /// (with and without content-length), no redirects followed, 5xx is
    /// "unavailable", 4xx "invalid", 5 s timeout, https only.
    #[tokio::test]
    async fn http_fetch_rules() {
        let (srv, c) = http(patterns()).await;
        let ok = srv.url("a", "/doc");
        srv.route("/doc", Route::json(doc_for(&ok)));
        let d = c.get(&ok).await.unwrap();
        assert_eq!(d.client_name.as_deref(), Some("Claude"));
        assert!(c.get(&ok).await.is_ok());
        assert_eq!(srv.hits("/doc"), 1, "cached");

        for (path, cl) in [("/big", true), ("/big-chunked", false)] {
            let url = srv.url("a", path);
            let mut body = doc_for(&url).into_bytes();
            body.resize(MAX_DOC + 1, b' ');
            srv.route(
                path,
                Route {
                    content_length: cl,
                    ..Route::json(body)
                },
            );
            match c.get(&url).await {
                Err(CimdError::Invalid(e)) => assert!(e.text.contains("64 KiB"), "{e}"),
                r => panic!("{path}: {r:?}"),
            }
        }
        let url = srv.url("a", "/exactly-64k");
        let mut body = doc_for(&url).into_bytes();
        body.resize(MAX_DOC, b' ');
        srv.route(
            "/exactly-64k",
            Route {
                content_length: false,
                ..Route::json(body)
            },
        );
        assert!(c.get(&url).await.is_ok(), "64 KiB is fine");

        let target = srv.url("a", "/target");
        srv.route("/target", Route::json(doc_for(&srv.url("a", "/redirect"))));
        srv.route(
            "/redirect",
            Route {
                status: 302,
                headers: vec![("location".into(), target.clone())],
                content_length: true,
                ..Default::default()
            },
        );
        assert!(matches!(
            c.get(&srv.url("a", "/redirect")).await,
            Err(CimdError::Invalid(_))
        ));
        assert_eq!(srv.hits("/target"), 0, "redirect not followed");

        srv.route(
            "/500",
            Route {
                status: 500,
                content_length: true,
                ..Default::default()
            },
        );
        assert!(matches!(
            c.get(&srv.url("a", "/500")).await,
            Err(CimdError::Unavailable(_))
        ));
        assert!(matches!(
            c.get(&srv.url("a", "/404")).await,
            Err(CimdError::Invalid(_))
        ));

        srv.route(
            "/slow",
            Route::json(doc_for(&srv.url("a", "/slow"))).delayed(Duration::from_secs(30)),
        );
        let t = Instant::now();
        let r = c.get(&srv.url("a", "/slow")).await;
        let took = t.elapsed();
        assert!(matches!(r, Err(CimdError::Unavailable(_))), "{r:?}");
        assert!(
            took >= FETCH_TIMEOUT && took < FETCH_TIMEOUT + Duration::from_secs(2),
            "{took:?}"
        );

        // http:// is refused by the URL check and by the client itself.
        let plain = format!("http://a.cimd.test:{}/doc", srv.port);
        assert!(matches!(c.get(&plain).await, Err(CimdError::Invalid(_))));
        assert!(matches!(
            c.fetcher.get(&plain, "a.cimd.test").await,
            Err(CimdError::Unavailable(_))
        ));
        assert_eq!(
            srv.total_hits(),
            1 + 2 + 1 + 1 + 1 + 1 + 1,
            "nothing else reached the server"
        );
    }

    /// 60 concurrent requests for one slow document: one fetch, everybody
    /// gets the result; 40 distinct slow documents on 10 hosts: never more
    /// than MAX_FETCHES connections at once, at least MAX_FETCHES served,
    /// the others refused at once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn fetches_shared_and_bounded() {
        let (srv, c) = http(patterns()).await;
        let c = Arc::new(c);
        let one = srv.url("a", "/one");
        srv.route(
            "/one",
            Route::json(doc_for(&one)).delayed(Duration::from_millis(300)),
        );
        let mut tasks = Vec::new();
        for _ in 0..60 {
            let (c, one) = (c.clone(), one.clone());
            tasks.push(tokio::spawn(async move { c.get(&one).await }));
        }
        for t in tasks {
            assert!(t.await.unwrap().is_ok());
        }
        assert_eq!(srv.hits("/one"), 1, "one fetch for 60 callers");
        assert!(c.inflight.lock().unwrap().is_empty());

        // Errors are shared too (and not cached).
        srv.route(
            "/bad",
            Route {
                status: 500,
                content_length: true,
                delay: Duration::from_millis(300),
                ..Default::default()
            },
        );
        let bad = srv.url("a", "/bad");
        let mut tasks = Vec::new();
        for _ in 0..30 {
            let (c, bad) = (c.clone(), bad.clone());
            tasks.push(tokio::spawn(async move { c.get(&bad).await }));
        }
        for t in tasks {
            assert!(matches!(t.await.unwrap(), Err(CimdError::Unavailable(_))));
        }
        assert_eq!(srv.hits("/bad"), 1);

        let mut tasks = Vec::new();
        for i in 0..40 {
            let path = format!("/many/{i}");
            let url = srv.url(&format!("h{}", i % 10), &path);
            srv.route(
                &path,
                Route::json(doc_for(&url)).delayed(Duration::from_millis(200)),
            );
            let c = c.clone();
            tasks.push(tokio::spawn(async move { c.get(&url).await }));
        }
        let mut served = 0;
        for t in tasks {
            match t.await.unwrap() {
                Ok(_) => served += 1,
                Err(CimdError::Unavailable(e)) => assert!(e.text.contains("in progress"), "{e}"),
                r => panic!("{r:?}"),
            }
        }
        assert!(served >= MAX_FETCHES, "{served} served");
        assert_eq!(
            srv.total_hits(),
            1 + 1 + served,
            "refused ones never fetched"
        );
        assert!(
            srv.max_active() <= MAX_FETCHES,
            "{} connections at once",
            srv.max_active()
        );
        assert!(srv.max_active() >= 2, "fetches do run in parallel");
        assert!(c.inflight.lock().unwrap().is_empty());
        assert!(c.per_host.lock().unwrap().is_empty());
    }

    /// A caller that gives up (request cancelled) does not leave its fetch
    /// behind, and a waiter takes over.
    #[tokio::test]
    async fn cancelled_fetch_cleans_up() {
        let (srv, c) = http(patterns()).await;
        let url = srv.url("a", "/c");
        srv.route(
            "/c",
            Route::json(doc_for(&url)).delayed(Duration::from_millis(300)),
        );
        let r = tokio::time::timeout(Duration::from_millis(50), c.get(&url)).await;
        assert!(r.is_err(), "timed out");
        assert!(c.inflight.lock().unwrap().is_empty(), "nothing left behind");
        assert!(c.get(&url).await.is_ok());
    }

    /// All fetch slots busy: the caller gets "unavailable" at once (it does
    /// not wait for a slot) and nothing is fetched.
    #[tokio::test]
    async fn fetch_slots_full() {
        let (srv, c) = http(patterns()).await;
        let url = srv.url("a", "/doc");
        srv.route("/doc", Route::json(doc_for(&url)));
        let held = c
            .fetch_slots
            .acquire_many(MAX_FETCHES as u32)
            .await
            .unwrap();
        let t = Instant::now();
        match c.get(&url).await {
            Err(CimdError::Unavailable(e)) => assert!(e.text.contains("in progress"), "{e}"),
            r => panic!("{r:?}"),
        }
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(srv.total_hits(), 0);
        drop(held);
        assert!(c.get(&url).await.is_ok());
    }

    /// MAX_FETCHES_PER_HOST slow fetches from one host: a third URL on that
    /// host is refused at once and not fetched, another host is served, and
    /// the slots come back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn per_host_cap() {
        let (srv, c) = http(patterns()).await;
        let c = Arc::new(c);
        let mut slow = Vec::new();
        for i in 0..MAX_FETCHES_PER_HOST {
            let path = format!("/slow/{i}");
            let url = srv.url("a", &path);
            srv.route(
                &path,
                Route::json(doc_for(&url)).delayed(Duration::from_millis(800)),
            );
            let c = c.clone();
            slow.push(tokio::spawn(async move { c.get(&url).await }));
        }
        let t = Instant::now();
        while c.per_host.lock().unwrap().get("a.cimd.test") != Some(&MAX_FETCHES_PER_HOST) {
            assert!(
                t.elapsed() < Duration::from_secs(2),
                "slow fetches never started"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let third = srv.url("a", "/third");
        srv.route("/third", Route::json(doc_for(&third)));
        let t = Instant::now();
        match c.get(&third).await {
            Err(CimdError::Unavailable(e)) => assert!(e.text.contains("from a.cimd.test"), "{e}"),
            r => panic!("{r:?}"),
        }
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "{:?}",
            t.elapsed()
        );
        assert_eq!(srv.hits("/third"), 0);
        let other = srv.url("b", "/other");
        srv.route("/other", Route::json(doc_for(&other)));
        assert!(c.get(&other).await.is_ok(), "another host is not held up");
        for s in slow {
            assert!(s.await.unwrap().is_ok());
        }
        assert!(c.per_host.lock().unwrap().is_empty());
        assert!(c.get(&third).await.is_ok());
    }

    /// A URL whose host is an IP address in any spelling never reaches the
    /// network, even past `check_url` (the fetch itself refuses it): the
    /// HTTP client would connect to it without asking the resolver.
    #[tokio::test]
    async fn ip_address_hosts_never_fetched() {
        let (srv, c) = http(patterns()).await;
        srv.route("/doc", Route::json("{}"));
        for host in [
            "127.0.0.1",
            "127.1",
            "0x7f.0.0.1",
            "0177.0.0.1",
            "%31%32%37.0.0.1",
            "127.0.0.1.",
            "\u{ff11}\u{ff12}\u{ff17}.\u{ff10}.\u{ff10}.\u{ff11}",
            "[::1]",
            "[::ffff:127.0.0.1]",
        ] {
            let url = format!("https://{host}:{}/doc", srv.port);
            for r in [
                c.get(&url).await.map(|_| ()),
                c.fetch(&url).await.map(|_| ()),
            ] {
                match r {
                    Err(CimdError::Invalid(e)) => {
                        assert!(e.text.contains("public DNS name"), "{e}")
                    }
                    r => panic!("{url}: {r:?}"),
                }
            }
        }
        assert_eq!(srv.total_hits(), 0);
    }

    /// The production client (resolver [`PublicOnly`]) refuses a name that
    /// resolves to loopback (offline: `localhost` from /etc/hosts) before
    /// connecting: the local server, which listens on 127.0.0.1, gets
    /// nothing.
    #[tokio::test]
    async fn production_client_refuses_private_resolution() {
        let srv = Server::start().await;
        srv.route("/doc", Route::json("{}"));
        let f = Fetcher::Http(http_client(PublicOnly, Some(ca())).unwrap());
        match f
            .get(&format!("https://localhost:{}/doc", srv.port), "localhost")
            .await
        {
            Err(CimdError::Unavailable(e)) => assert!(e.text.contains("no public address"), "{e}"),
            r => panic!("{r:?}"),
        }
        assert_eq!(srv.total_hits(), 0);
    }

    #[tokio::test]
    #[ignore]
    async fn live_vendor_documents() {
        let c = Cimd::new(patterns()).unwrap();
        for u in [CLAUDE, CLAUDE_CODE, CHATGPT] {
            let d = c.get(u).await.unwrap_or_else(|e| panic!("{u}: {e}"));
            eprintln!("{u}: {d:?}");
        }
        let g = c.get(CHATGPT).await.unwrap();
        let keys = c.keys(&g, false).await.unwrap();
        assert!(keys.iter().any(|k| k.kty == "RSA"), "{keys:?}");
        // SSRF guard on a public name that resolves to loopback.
        let e = c.get("https://localtest.me/x").await.unwrap_err();
        eprintln!("localtest.me: {e}");
        assert!(
            matches!(&e, CimdError::Unavailable(m) if m.text.contains("no public address")),
            "{e}"
        );
    }
}
