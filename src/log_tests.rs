//! Nothing secret in the output: neither what clients send, nor what the
//! client metadata documents say, nor the credentials issued here. And
//! nobody can write or break a line of the log, not even with the header of
//! the client address. The test runs itself again
//! as a child process, which serves complete apps on loopback and sends them
//! requests full of made-up secrets, with the logs of the dependencies at
//! trace level; the parent reads all the child wrote on stdout and stderr.

use crate::cimd::{
    Cimd, MAX_FETCHES, MAX_FETCHES_PER_HOST, PublicOnly,
    tests::{CHATGPT, CHATGPT_DOC, CLAUDE, CLAUDE_DOC},
};
use crate::flow_tests::{app_with, authorize, challenge, exchange, form, send};
use crate::jwt::tests::{Signer, claims};
use crate::oauth::tests::{TEST_USER, config, tmp_dir};
use crate::oauth::{digest, unix_now};
use crate::test_https::{LocalResolver, Route, Server, ca};
use crate::{AuthFailures, Guard, Limits, OAuth};
use axum::Router;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::fmt::{Debug, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Set in the child: the directory for its state and [`ISSUED`].
const CHILD: &str = "MCP_OAUTH_LOG_TEST_DIR";
/// The credentials the child was issued, one per line, for the parent.
const ISSUED: &str = "issued";
/// The lines the child expects in its log, for the parent: exactly those
/// that start with one of [`EXACT`] or end with [`EXACT_END`], in any order.
const EXPECTED: &str = "expected";
const EXACT: [&str; 5] = [
    "banning ",
    "oauth: client",
    "oauth: registered ",
    "oauth: owner@",
    "oauth: using ",
];
/// The failures of the apps that ban at the second one.
const EXACT_END: &str = "/2 in window]";
/// How every line of the child's stderr starts: the crate's own lines, then
/// what [`Log`] and [`Trace`] write. Anything else is a broken line.
const STARTS: [&str; 6] = [
    "oauth: ",
    "auth failure (",
    "banning ",
    "debug: unknown path ",
    "log ",
    "tracing ",
];

/// Each made-up secret is `fakesecret-<place>`, so a secret cut short is
/// found too. All comparisons are in lower case.
const PREFIX: &str = "fakesec";
/// Secrets whose start is encoded, with the start of each form they could
/// take in the output.
const ENCODED: [(&str, &[&str]); 4] = [
    ("fake%2Fslash-secret", &["fake%2f", "fake/s"]),
    ("%66ake-letter-secret", &["%66ake", "fake-l"]),
    (
        "%C3%A9t%C3%A9-secret",
        &["%c3%a9", "été", "\\u{e9}t", "\\xc3\\xa9", "Ã©"],
    ),
    (
        "%E2%98%83-snow-secret",
        &[
            "%e2%98%83",
            "\u{2603}",
            "\\u{2603}",
            "\\xe2\\x98",
            "-snow-s",
        ],
    ),
];
/// What could break a line, hide a part of it or change its order: control
/// characters, an ANSI colour, the Unicode line and paragraph separators,
/// bidirectional marks, zero-width characters.
const HOSTILE: [&str; 20] = [
    "\n",
    "\r",
    "\r\n",
    "\t",
    "\0",
    "\u{8}",
    "\u{1b}[31m",
    "\u{1b}[2K\u{1b}[1A",
    "\u{7f}",
    "\u{85}",
    "\u{9b}31m",
    "\u{2028}",
    "\u{2029}",
    "\u{202e}",
    "\u{2066}",
    "\u{200f}",
    "\u{200b}",
    "\u{200d}",
    "\u{2060}",
    "\u{feff}",
];
const CLAUDE_CB: &str = "https://claude.ai/api/mcp/auth_callback";
const TOKEN_URL: &str = "https://issuer.test/oauth/token";
/// Reasons given for several documents.
const LIST: &str = "a client metadata list must be an array";
const STRINGS: &str = "a client metadata list must be strings";
const METHOD: &str = "client metadata offers no usable token_endpoint_auth_method";
const URL: &str = "bad client_id URL";
const DNS: &str = "DNS error or no public address";
const BROKEN: &str = "broken HTTP response";

/// `Authorization: Basic` of the token endpoint.
const BASIC: &str = "unknown:fakesecret-basic";

const FORM: &str = "content-type: application/x-www-form-urlencoded\r\n";

#[test]
fn no_secret_in_the_output() {
    if let Some(dir) = std::env::var_os(CHILD) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        return rt.block_on(child(Path::new(&dir)));
    }
    let dir = tmp_dir("log");
    std::fs::create_dir_all(&dir).unwrap();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "log_tests::no_secret_in_the_output"])
        .args(["--nocapture", "--test-threads=1"])
        .env(CHILD, &dir)
        .env("RUST_LOG", "trace")
        .output()
        .unwrap();
    let issued = std::fs::read_to_string(dir.join(ISSUED)).unwrap_or_default();
    let expected = std::fs::read_to_string(dir.join(EXPECTED)).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let text = format!("{}\n{stderr}", String::from_utf8_lossy(&out.stdout));
    assert!(out.status.success(), "the child failed:\n{text}");

    let basic = STANDARD.encode(BASIC);
    let mut secrets = vec![PREFIX, &basic[..12]];
    secrets.extend(ENCODED.iter().flat_map(|(_, forms)| forms.iter()));
    assert_eq!(
        issued.lines().count(),
        14,
        "credentials issued to the child"
    );
    // Random: the first 12 characters are enough.
    secrets.extend(issued.lines().map(|s| &s[..12]));
    let secrets: Vec<String> = secrets.iter().map(|s| s.to_lowercase()).collect();
    let leaks: Vec<&str> = text
        .lines()
        .filter(|l| {
            let l = l.to_lowercase();
            secrets.iter().any(|s| l.contains(s))
        })
        .collect();
    assert!(leaks.is_empty(), "secrets in:\n{}", leaks.join("\n"));

    // Whole lines only, and nothing that a terminal or an editor could show
    // as another line or in another order.
    let whole = stderr.strip_suffix('\n').expect("a whole last line");
    let broken: Vec<&str> = whole
        .split('\n')
        .filter(|l| {
            !STARTS.iter().any(|s| l.starts_with(s))
                || l.chars().any(char::is_control)
                || HOSTILE.iter().any(|h| l.contains(h))
        })
        .collect();
    assert!(broken.is_empty(), "broken lines: {broken:#?}");

    // One line for each refusal, sign-in, registration, cached copy and ban,
    // and for each failure before these bans.
    let mut got: Vec<&str> = stderr
        .lines()
        .filter(|l| EXACT.iter().any(|s| l.starts_with(s)) || l.ends_with(EXACT_END))
        .collect();
    let mut want: Vec<&str> = expected.lines().collect();
    got.sort_unstable();
    want.sort_unstable();
    assert!(want.len() > 150, "{} lines expected", want.len());
    for l in got.iter().chain(&want) {
        let n = |v: &[&str]| v.iter().filter(|x| *x == l).count();
        assert_eq!(n(&got), n(&want), "times in the log: {l}");
    }

    // The logs of the dependencies were captured during each of these
    // fetches, not only before.
    let fetched = |l: &&&str| l.contains(" from \"doc-") || l.contains(" from \"keys-");
    assert!(want.iter().filter(fetched).count() > 100);
    for l in want.iter().filter(fetched) {
        let host = format!("\"{}\"", l.split('"').nth(1).unwrap());
        for start in ["log reqwest::connect: ", "tracing hyper_util::"] {
            let mut lines = stderr.lines();
            assert!(
                lines.any(|l| l.starts_with(start) && l.contains(&host)),
                "no {start:?} line for {host}"
            );
        }
    }

    // The output was captured, and every kind of line was in it.
    for line in [
        "debug: unknown path GET",
        "debug: unknown path POST",
        "debug: unknown path other",
    ] {
        assert!(text.lines().any(|l| l == line), "no {line:?} in:\n{text}");
    }
    for part in [
        "log capture: works",
        "tracing capture: message=works",
        "log capture: still works",
        "tracing capture: message=still works",
        "log reqwest::connect: starting new connection",
        "tracing hyper_util::",
        "auth failure (bearer token) from 192.0.2.1 ",
        "auth failure (oauth client secret) from 192.0.2.1 ",
        "auth failure (oauth client assertion) from 192.0.2.1 ",
        "auth failure (oauth enrolment code) from 192.0.2.1 ",
        "auth failure (oauth PKCE verifier) from ",
        "banning 192.0.2.1 for ",
        "oauth: enrolment code refused for \"(unknown address)\": ",
        "oauth: enrolment code refused for \"owner@example.org\": ",
        "oauth: authorization code replay, revoking family ",
        "oauth: refresh token reuse, revoking family ",
        "oauth: dynamic client registration closed ",
    ] {
        assert!(text.contains(part), "no {part:?} in:\n{text}");
    }
}

// --------------------------------------------------------------- child

/// Writes the `log` records of the dependencies to stderr.
struct Log;

impl log::Log for Log {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, r: &log::Record) {
        eprintln!("log {}: {}", r.target(), r.args());
    }
    fn flush(&self) {}
}

/// Writes the `tracing` spans and events of the dependencies to stderr.
struct Trace;

#[derive(Default)]
struct Fields(String);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn Debug) {
        let _ = write!(self.0, " {field}={value:?}");
    }
}

impl tracing::Subscriber for Trace {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, a: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let mut f = Fields::default();
        a.record(&mut f);
        eprintln!("tracing span {}:{}", a.metadata().target(), f.0);
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, r: &tracing::span::Record<'_>) {
        let mut f = Fields::default();
        r.record(&mut f);
        eprintln!("tracing record:{}", f.0);
    }
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut f = Fields::default();
        e.record(&mut f);
        eprintln!("tracing {}:{}", e.metadata().target(), f.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// [`LocalResolver`], but `private.cimd.test` has the addresses of
/// `localhost`, checked by the production resolver.
struct Resolver;

impl reqwest::dns::Resolve for Resolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        match name.as_str() {
            "private.cimd.test" => PublicOnly.resolve("localhost".parse().unwrap()),
            _ => LocalResolver.resolve(name),
        }
    }
}

async fn serve(app: Router) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await });
    addr
}

/// One request as raw bytes, with secrets in its headers (`Authorization`
/// too, unless `headers` has one); returns the status and the body.
async fn raw(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &str,
    body: &str,
) -> (u16, String) {
    let auth = if headers.contains("authorization:") {
        ""
    } else {
        "authorization: Bearer fakesecret-bearer\r\n"
    };
    let req = format!(
        "{method} {target} HTTP/1.1\r\nhost: issuer.test\r\nconnection: close\r\n\
         cf-connecting-ip: 192.0.2.1\r\ncookie: sid=fakesecret-cookie\r\n\
         user-agent: fakesecret-agent/1.0\r\nreferer: https://x.test/fakesecret-referer\r\n\
         x-custom: fakesecret-custom\r\n{auth}{headers}content-length: {}\r\n\r\n{body}",
        body.len()
    );
    raw_request(addr, &req).await
}

async fn raw_request(addr: SocketAddr, req: &str) -> (u16, String) {
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.unwrap();
    let resp = String::from_utf8_lossy(&resp).into_owned();
    let status = resp[9..12].parse().unwrap();
    let body = resp.split_once("\r\n\r\n").unwrap().1.to_string();
    (status, body)
}

async fn post(addr: SocketAddr, path: &str, headers: &str, pairs: &[(&str, &str)]) -> u16 {
    let body = serde_urlencoded::to_string(pairs).unwrap();
    raw(addr, "POST", path, &format!("{FORM}{headers}"), &body)
        .await
        .0
}

async fn authorize_get(addr: SocketAddr, pairs: &[(&str, &str)]) -> u16 {
    let q = serde_urlencoded::to_string(pairs).unwrap();
    raw(addr, "GET", &format!("/oauth/authorize?{q}"), "", "")
        .await
        .0
}

fn limits() -> Limits {
    Limits {
        per_ip_burst: 1000.0,
        max_failures: 1000,
        ..Default::default()
    }
}

async fn child(dir: &Path) {
    log::set_logger(&Log).unwrap();
    log::set_max_level(log::LevelFilter::Trace);
    // Global, so for all threads: with a subscriber of one thread, this test
    // could pass because it saw nothing of the others.
    tracing::subscriber::set_global_default(Trace).unwrap();
    log::trace!(target: "capture", "works");
    tracing::trace!(target: "capture", "works");

    let srv = Server::start().await;
    let oauth = |allowlist| {
        let mut c = config(&dir.join("state"));
        c.cimd_allowlist = allowlist;
        let cimd = Cimd::new_http_for_tests(c.redirect_patterns.clone(), Resolver, ca());
        OAuth::with_cimd(c, cimd).unwrap()
    };
    // A public client and one with private_key_jwt, with secrets in the
    // path and query of their client_id.
    let path = "/fakesecret-page?key=fakesecret-page-query";
    let page = srv.url("claude", path);
    let doc = CLAUDE_DOC.replace(CLAUDE, &page);
    srv.route(path, Route::json(doc.replace("Claude", "fakesecret-name")));
    let signer = Signer::es256();
    let keys = "/fakesecret-keys?key=fakesecret-keys-query";
    let set = json!({"keys": [signer.jwk("k1")]});
    srv.route(keys, Route::json(set.to_string()));
    let chat = Chat::new(&srv, "/fakesecret-chat", &srv.url("keys", keys));

    let open = oauth(None);
    let app = app_with(&open, limits());
    let addr = serve(app.clone()).await;
    unknown_paths(addr).await;
    mcp_route(addr).await;
    let mut log = Vec::new();
    let (dcr, client_secret) = register(addr, &mut log).await;
    authorize_route(addr, &page).await;
    login(addr, &open, &page).await;
    token_route(addr, &dcr).await;
    refused_urls(addr, &srv, &mut log).await;
    refused_documents(addr, &srv, &mut log).await;
    refused_keys(addr, &srv, &signer, &mut log).await;
    fetch_caps(addr, &srv, &mut log).await;
    rejected_assertions(addr, &chat, &signer, &mut log).await;
    let mut issued = flow(&app, &open, &page, &mut log).await;
    issued.push(client_secret);
    issued.push(authorize(&open, &app, &dcr, CLAUDE_CB, &[]).await);
    signed_in(&format!("client {dcr}"), &mut log);

    // The same state with an allowlist: registration is closed.
    let closed = oauth(Some(vec![page.clone(), chat.id.clone()]));
    let app = app_with(&closed, limits());
    let addr = serve(app.clone()).await;
    allowlist(addr, &dcr, &mut log).await;
    rejected_assertions(addr, &chat, &signer, &mut log).await;
    issued.extend(flow(&app, &closed, &page, &mut log).await);

    // A valid assertion, but no room for its jti.
    closed.fill_jtis_for_tests();
    let good = signer.sign(Some("k1"), &claims(&chat.id, TOKEN_URL, unix_now()));
    assert_eq!(chat.token(addr, &good).await, 503);
    log.push("oauth: client from \"chat.cimd.test\": too many recent client assertions".into());

    // A fetch is refused, but there is a cached copy.
    let down = Route {
        status: 503,
        ..Route::json("fakesecret")
    };
    srv.route(path, down);
    closed.cimd().age(Duration::from_secs(3700));
    assert_eq!(authorize_get(addr, &[("client_id", &page)]).await, 303);
    log.push(refused("claude.cimd.test", "HTTP status 503"));
    log.push("oauth: using the cached client metadata of \"claude.cimd.test\"".into());

    // Bans: by unknown paths, then for each kind of client address.
    let lim = Limits {
        max_failures: 2,
        count_unknown_path: Some(|_, _| true),
        ..limits()
    };
    let addr = serve(app_with(&closed, lim.clone())).await;
    for want in [404, 404, 429] {
        let (code, _) = raw(addr, "GET", "/mcp/t/fakesecret-ban", "", "").await;
        assert_eq!(code, want);
    }
    banned("unknown path", "192.0.2.1", &mut log);
    addresses(&closed, &lim, &mut log).await;
    log::trace!(target: "capture", "still works");
    tracing::trace!(target: "capture", "still works");
    std::fs::write(dir.join(ISSUED), issued.join("\n")).unwrap();
    std::fs::write(dir.join(EXPECTED), log.join("\n")).unwrap();
}

async fn unknown_paths(addr: SocketAddr) {
    let long = format!("/fakesecret-long/{}/fakesecret-end", "x".repeat(8000));
    let mut targets = vec![
        "/mcp/t/fakesecret-path".to_string(),
        "/nope?key=fakesecret-query&fakesecret-key".into(),
        "http://issuer.test/fakesecret-absolute?fakesecret-absolute-query".into(),
        long,
    ];
    targets.extend(ENCODED.iter().map(|(s, _)| format!("/mcp/t/{s}")));
    for target in &targets {
        // The invented methods: short and long are stored differently.
        for method in ["GET", "POST", "FAKESECRET-1", "FAKESECRET-INVENTED-METHOD"] {
            let body = r#"{"token":"fakesecret-body"}"#;
            let (code, _) = raw(addr, method, target, "", body).await;
            assert_eq!(code, 404, "{method}");
        }
    }
}

async fn mcp_route(addr: SocketAddr) {
    let body = r#"{"token":"fakesecret-mcp-body"}"#;
    for method in ["POST", "FAKESECRET-MCP-METHOD"] {
        let (code, _) = raw(addr, method, "/mcp?key=fakesecret-mcp-query", "", body).await;
        assert_eq!(code, 401, "{method}");
    }
    for path in ["/oauth/authorize", "/oauth/token", "/oauth/register"] {
        let target = format!("{path}?key=fakesecret-route-query");
        let (code, _) = raw(addr, "FAKESECRET-ROUTE", &target, "", body).await;
        assert_eq!(code, 405, "{path}");
    }
}

/// Registers a confidential client; returns its id and secret.
async fn register(addr: SocketAddr, log: &mut Vec<String>) -> (String, String) {
    let json = "content-type: application/json\r\n";
    for body in [
        r#"{"redirect_uris":["https://x.test/fakesecret-redirect"]}"#,
        r#"{"redirect_uris":"fakesecret-json"}"#,
        r#"{"fakesecret-json"#,
        r#"{"redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"token_endpoint_auth_method":"fakesecret-method"}"#,
    ] {
        assert_eq!(
            raw(addr, "POST", "/oauth/register", json, body).await.0,
            400
        );
    }
    let body = json!({
        "client_name": format!("fakesecret-name {}", HOSTILE.join("fakesecret")),
        "redirect_uris": [
            "https://chatgpt.com/aip/fakesecret-redirect-path/cb?key=fakesecret-redirect-query",
            "https://claude.ai/api/mcp/auth_callback",
        ],
        "token_endpoint_auth_method": "client_secret_post",
        "client_uri": "https://x.test/fakesecret-ignored",
    });
    let (code, body) = raw(addr, "POST", "/oauth/register", json, &body.to_string()).await;
    assert_eq!(code, 201, "{body}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    let s = |k: &str| v[k].as_str().unwrap().to_string();
    log.push(format!(
        "oauth: registered client {} (client_secret_post, chatgpt.com claude.ai)",
        s("client_id")
    ));
    (s("client_id"), s("client_secret"))
}

async fn authorize_route(addr: SocketAddr, page: &str) {
    let unknown = [("client_id", "fakesecret-client-id")];
    assert_eq!(authorize_get(addr, &unknown).await, 400);
    let cb = CLAUDE_CB;
    for (redirect, kind, want) in [
        ("https://claude.ai/fakesecret-callback", "code", 400),
        (cb, "fakesecret-type", 303),
        (cb, "code", 303),
    ] {
        let code = authorize_get(
            addr,
            &[
                ("client_id", page),
                ("redirect_uri", redirect),
                ("response_type", kind),
                ("state", "fakesecret-state"),
                ("code_challenge", "fakesecret-challenge"),
                ("scope", "fakesecret-scope"),
                ("resource", "https://x.test/fakesecret-resource"),
            ],
        )
        .await;
        assert_eq!(code, want);
    }
}

/// Refused sign-ins: the code typed as the address, then a wrong code.
async fn login(addr: SocketAddr, o: &OAuth, page: &str) {
    o.users().allow(TEST_USER).unwrap();
    o.users().enrol_code(TEST_USER).unwrap();
    let ch = challenge();
    for email in ["fakesecret-typed-code", "fakesecret@x.test", TEST_USER] {
        let pairs = [
            ("step", "login"),
            ("client_id", page),
            ("response_type", "code"),
            ("state", "fakesecret-login-state"),
            ("code_challenge", ch.as_str()),
            ("code_challenge_method", "S256"),
            ("email", email),
            ("code", "fakesecret-code"),
        ];
        assert_eq!(post(addr, "/oauth/authorize", "", &pairs).await, 401);
    }
    let pairs = [("step", "consent"), ("ticket", "fakesecret-ticket")];
    assert_eq!(post(addr, "/oauth/authorize", "", &pairs).await, 400);
}

async fn token_route(addr: SocketAddr, dcr: &str) {
    let url = "/oauth/token?key=fakesecret-token-query";
    let secrets = [
        ("code", "fakesecret-auth-code"),
        ("code_verifier", "fakesecret-verifier"),
        ("refresh_token", "fakesecret-refresh"),
        ("redirect_uri", "https://x.test/fakesecret-token-redirect"),
        ("grant_type", "fakesecret-grant-type"),
        ("client_secret", "fakesecret-client-secret"),
    ];
    for id in ["fakesecret-client", dcr] {
        let mut pairs = secrets.to_vec();
        pairs.push(("client_id", id));
        assert_eq!(post(addr, url, "", &pairs).await, 401);
    }
    let basic = format!("authorization: Basic {}\r\n", STANDARD.encode(BASIC));
    assert_eq!(post(addr, url, &basic, &secrets).await, 401);
    let revoke = [("token", "fakesecret-revoked")];
    assert_eq!(post(addr, "/oauth/revoke", "", &revoke).await, 200);
}

/// The log of a sign-in and of the consent after it.
fn signed_in(client: &str, log: &mut Vec<String>) {
    log.push(format!(
        "oauth: {TEST_USER} signed in with an enrolment code for {client}"
    ));
    log.push(format!("oauth: {TEST_USER} authorized {client}"));
}

/// Three authorizations: a wrong PKCE verifier, a replayed code, a reused
/// refresh token. Returns the codes and tokens issued.
async fn flow(app: &Router, o: &OAuth, page: &str, log: &mut Vec<String>) -> Vec<String> {
    for _ in 0..3 {
        signed_in("client from \"claude.cimd.test\"", log);
    }
    let cb = CLAUDE_CB;
    let code = authorize(o, app, page, cb, &[]).await;
    let mut wrong = exchange(page, &code, cb);
    wrong.retain(|(k, _)| *k != "code_verifier");
    wrong.push(("code_verifier", "fakesecret-wrong-verifier"));
    assert_eq!(send(app, form("/oauth/token", &wrong)).await.status, 400);
    let mut issued = vec![code];

    for reuse_refresh in [false, true] {
        let code = authorize(o, app, page, cb, &[]).await;
        let first = exchange(page, &code, cb);
        let r = send(app, form("/oauth/token", &first)).await;
        assert_eq!(r.status, 200, "{}", r.body);
        let token = |k: &str| r.json()[k].as_str().unwrap().to_string();
        let refresh = token("refresh_token");
        if reuse_refresh {
            let again = [
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh.as_str()),
                ("client_id", page),
            ];
            for want in [200, 400] {
                assert_eq!(send(app, form("/oauth/token", &again)).await.status, want);
            }
            issued.push(refresh);
        } else {
            assert_eq!(send(app, form("/oauth/token", &first)).await.status, 400);
            issued.extend([token("access_token"), refresh]);
        }
        issued.push(code);
    }
    issued
}

async fn allowlist(addr: SocketAddr, dcr: &str, log: &mut Vec<String>) {
    let code = authorize_get(addr, &[("client_id", dcr), ("state", "fakesecret-state")]).await;
    assert_eq!(code, 400);
    for why in [
        "new authorizations need an allowlisted client_id",
        "grant refused",
        "authorization_code refused",
    ] {
        log.push(format!(
            "oauth: client_id {dcr} was registered by DCR, which is closed; {why}"
        ));
    }
    let plain = ("other.cimd.test".into(), "other.cimd.test".into());
    for (host, shown) in hosts().into_iter().chain([plain]) {
        let id = format!("https://{host}/fakesecret-other?key=fakesecret-other-query");
        let pairs = [("client_id", id.as_str()), ("state", "fakesecret-state")];
        assert_eq!(authorize_get(addr, &pairs).await, 400);
        assert_eq!(post(addr, "/oauth/token", "", &pairs).await, 401);
        let line = format!("oauth: client_id from \"{shown}\" is not in the CIMD allowlist");
        log.extend([line.clone(), line]);
    }
    for (id, grant) in [
        (dcr, "fakesecret-closed-grant"),
        (dcr, "authorization_code"),
    ] {
        let pairs = [
            ("client_id", id),
            ("grant_type", grant),
            ("refresh_token", "fakesecret-closed-refresh"),
        ];
        assert_eq!(post(addr, "/oauth/token", "", &pairs).await, 401);
    }
    let body = r#"{"redirect_uris":["https://x.test/fakesecret-closed"]}"#;
    let (code, _) = raw(addr, "POST", "/oauth/register", "", body).await;
    assert_eq!(code, 403);
}

/// Hosts that nobody could have, and how the log shows them: escaped, and
/// cut to the length of the longest DNS name.
fn hosts() -> [(String, String); 3] {
    let h252 = "h".repeat(252);
    [
        (
            // All of [`HOSTILE`] that a host can have here.
            "a\u{85}b\u{9b}31mc\u{2028}d\u{2029}e\u{202e}f\u{2066}g\u{200f}h\u{200b}i\u{200d}j\u{2060}k\u{feff}.x".into(),
            r"a\u{85}b\u{9b}31mc\u{2028}d\u{2029}e\u{202e}f\u{2066}g\u{200f}h\u{200b}i\u{200d}j\u{2060}k\u{feff}.x".into(),
        ),
        (
            format!("{h252}hfakesecret-{}", "x".repeat(20_000)),
            format!("{h252}h"),
        ),
        (
            // Never cut inside a character.
            format!("{h252}\u{e9}fakesecret-{}", "x".repeat(20_000)),
            h252.clone(),
        ),
    ]
}

/// Text for every field of the documents.
fn hostile() -> String {
    let fake = "oauth: fakesecret-line auth failure (fakesecret-forged) from 192.0.2.66";
    let all = HOSTILE.map(|h| format!("fakesecret{h}{fake}"));
    all.join(" ")
}

fn refused(host: &str, why: &str) -> String {
    format!("oauth: client metadata from \"{host}\" refused: {why}")
}

/// Asks for a sign-in, then for a token, as client `id`, which is refused:
/// one line each time.
async fn refuse(addr: SocketAddr, id: &str, token: u16, line: String, log: &mut Vec<String>) {
    let pairs = [("client_id", id), ("state", "fakesecret-state")];
    assert_eq!(authorize_get(addr, &pairs).await, 400, "{line}");
    let code = post(addr, "/oauth/token", "", &pairs).await;
    assert_eq!(code, token, "{line}");
    log.extend([line.clone(), line]);
}

/// Every kind of URL that is refused before a fetch.
async fn refused_urls(addr: SocketAddr, srv: &Server, log: &mut Vec<String>) {
    let path = "/fakesecret-url?key=fakesecret-url-query";
    let long = "x".repeat(20_000);
    for (id, host) in [
        (format!("https://127.0.0.1{path}"), "127.0.0.1"),
        (
            format!("https://0x7f.0.0.1:{}{path}", srv.port),
            "0x7f.0.0.1",
        ),
        (format!("https://localhost{path}"), "localhost"),
        (
            format!("https://u:fakesecret-user@x.cimd.test{path}"),
            "(no host)",
        ),
        (format!("https://x.cimd.test{path}#fakesecret"), "(no host)"),
        (
            format!("https://x.cimd.test:fakesecret-port{path}"),
            "x.cimd.test",
        ),
        (
            "https://x.cimd.test?fakesecret-no-path".into(),
            "x.cimd.test",
        ),
        (format!("https://x.cimd.test/..{path}"), "x.cimd.test"),
        (format!("https://x.cimd.test{path}{long}"), "x.cimd.test"),
        (
            format!("https://x.cimd.test{path}{}", hostile()),
            "(no host)",
        ),
    ] {
        refuse(addr, &id, 401, refused(host, URL), log).await;
    }
    for (host, shown) in hosts() {
        let id = format!("https://{host}{path}");
        refuse(addr, &id, 401, refused(&shown, URL), log).await;
    }
}

/// Every kind of document that is refused, and of answer without one.
async fn refused_documents(addr: SocketAddr, srv: &Server, log: &mut Vec<String>) {
    let evil = hostile();
    let evil = evil.as_str();
    // Unless `changes` has another problem: no usable authentication method.
    let doc = |url: &str, changes: &Value| {
        let mut d = json!({
            "client_id": url, "client_name": evil, "client_uri": evil, "logo_uri": evil,
            "scope": evil, "contacts": [evil], "software_id": evil, (evil): {(evil): evil},
            "redirect_uris": [CLAUDE_CB, evil], "grant_types": ["authorization_code", evil],
            "response_types": ["code", evil], "token_endpoint_auth_method": evil,
            "token_endpoint_auth_signing_alg": evil, "jwks_uri": evil,
            "jwks": {"keys": [{"kty": evil, "kid": evil, "x": evil}, evil]},
        });
        let fields = d.as_object_mut().unwrap();
        fields.extend(changes.as_object().unwrap().clone());
        d.to_string()
    };
    let secret = "client metadata must not contain a client secret";
    let shared = "client metadata must not use a shared-secret token_endpoint_auth_method";
    let methods = "token_endpoint_auth_methods_supported";
    let uris = "client metadata needs 1 to 64 redirect_uris";
    let mut docs = vec![
        (json!({}), METHOD),
        (json!({ methods: ["tls_client_auth", evil] }), METHOD),
        (
            json!({ "client_id": evil }),
            "client metadata client_id differs from its URL",
        ),
        (json!({ "client_secret": evil }), secret),
        (json!({ "client_secret_expires_at": evil }), secret),
        (json!({ "redirect_uris": [] }), uris),
        (json!({ "redirect_uris": vec!["fakesecret"; 65] }), uris),
        (
            json!({ "redirect_uris": [evil, "https://x.test/fakesecret"] }),
            "none of the client's redirect_uris is allowed on this server",
        ),
        (
            json!({ "grant_types": [evil] }),
            "client metadata grant_types lacks authorization_code",
        ),
        (
            json!({ "response_types": [evil] }),
            "client metadata response_types lacks code",
        ),
        (
            json!({ "token_endpoint_auth_method": format!("client_secret_{evil}") }),
            shared,
        ),
        (json!({ methods: ["fakesecret".repeat(2000)] }), METHOD),
        (json!({ methods: vec!["fakesecret"; 2000] }), METHOD),
    ];
    for field in ["redirect_uris", "grant_types", "response_types", methods] {
        docs.push((json!({ field: evil }), LIST));
        docs.push((json!({ field: {(evil): evil} }), LIST));
        docs.push((json!({ field: ["code", {(evil): evil}] }), STRINGS));
    }
    for h in HOSTILE {
        let text = format!("fakesecret{h}oauth: fakesecret-line{h}");
        docs.push((json!({ methods: [text] }), METHOD));
    }
    // A route for each, given its URL, and the status at the token endpoint.
    type Answer<'a> = Box<dyn Fn(&str) -> Route + 'a>;
    let mut answers: Vec<(Answer, u16, String)> = Vec::new();
    for (changes, why) in docs {
        let body = move |url: &str| Route::json(doc(url, &changes));
        answers.push((Box::new(body), 401, why.into()));
    }
    for (body, why) in [
        (evil.to_string(), "client metadata is not JSON"),
        (
            format!("{{\"fakesecret\": {evil}"),
            "client metadata is not JSON",
        ),
        (
            format!("\"fakesecret{}", "\u{feff}".repeat(20_000)),
            "client metadata is not JSON",
        ),
        ("[".repeat(60_000), "client metadata is not JSON"),
        (String::new(), "client metadata is not JSON"),
        (
            json!([evil]).to_string(),
            "client metadata is not a JSON object",
        ),
        (
            json!(evil).to_string(),
            "client metadata is not a JSON object",
        ),
    ] {
        answers.push((
            Box::new(move |_| Route::json(body.clone())),
            401,
            why.into(),
        ));
    }
    for status in [201, 299, 302, 400, 404, 429, 600, 999, 500, 503, 599] {
        let answer = move |url: &str| Route {
            status,
            ..Route::json(doc(url, &json!({})))
        };
        let token = if (500..600).contains(&status) {
            503
        } else {
            401
        };
        answers.push((Box::new(answer), token, format!("HTTP status {status}")));
    }
    for content_length in [true, false] {
        let answer = move |_: &str| Route {
            content_length,
            ..Route::json("fakesecret".repeat(10_000))
        };
        let why = "document is larger than 64 KiB";
        answers.push((Box::new(answer), 401, why.into()));
    }
    // Cut short, then not HTTP.
    for (name, value) in [
        ("content-length", "50000"),
        ("fakesecret bad\u{1b}[31m", "x"),
    ] {
        let answer = move |_: &str| Route {
            headers: vec![(name.into(), value.into())],
            content_length: false,
            ..Route::json("{\"fakesecret\":")
        };
        answers.push((Box::new(answer), 503, BROKEN.into()));
    }
    for (n, (answer, token, why)) in answers.into_iter().enumerate() {
        let path = format!("/fakesecret-{n}?key=fakesecret-query");
        let url = srv.url(&format!("doc-{n}"), &path);
        let mut r = answer(&url);
        r.reason = "fakesecret-reason\t\u{202e}\u{2028}\u{85}".into();
        for name in ["location", "etag", "x-fakesecret", "set-cookie"] {
            r.headers
                .push((name.into(), "https://x.test/fakesecret-header".into()));
        }
        srv.route(&path, r);
        let line = refused(&format!("doc-{n}.cimd.test"), &why);
        refuse(addr, &url, token, line, log).await;
    }

    // No answer: no such name, a private address, the wrong certificate
    // name, nothing listening.
    let path = "/fakesecret-none?key=fakesecret-query";
    let closed = tokio::net::TcpSocket::new_v4().unwrap();
    closed.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    for (host, port, why) in [
        ("fakes.example", srv.port, DNS),
        ("private.cimd.test", srv.port, DNS),
        ("wrong.name.cimd.test", srv.port, "cannot connect"),
        ("closed.cimd.test", closed_port, "cannot connect"),
    ] {
        let url = format!("https://{host}:{port}{path}");
        refuse(addr, &url, 503, refused(host, why), log).await;
    }
    let url = format!("https://a\"b'c.example{path}");
    let line = refused(r#"a\"b'c.example"#, "URL refused by the HTTP client");
    refuse(addr, &url, 503, line, log).await;
}

/// A `private_key_jwt` client.
struct Chat {
    id: String,
}

impl Chat {
    /// Served at `path` of `chat.cimd.test`, with its keys at `keys`.
    fn new(srv: &Server, path: &str, keys: &str) -> Self {
        let path = format!("{path}?key=fakesecret-chat-query");
        let id = srv.url("chat", &path);
        let doc = CHATGPT_DOC
            .replace("https://chatgpt.com/oauth/jwks.json", keys)
            .replace(CHATGPT, &id)
            .replace("\"ChatGPT\"", "\"fakesecret-name\"");
        srv.route(&path, Route::json(doc));
        Chat { id }
    }

    /// Sends `assertion` to the token endpoint.
    async fn token(&self, addr: SocketAddr, assertion: &str) -> u16 {
        let pairs = [
            ("client_id", self.id.as_str()),
            ("client_assertion", assertion),
            ("client_assertion_type", crate::jwt::ASSERTION_TYPE),
            ("grant_type", "refresh_token"),
            ("refresh_token", "fakesecret-refresh"),
        ];
        post(addr, "/oauth/token", "", &pairs).await
    }
}

/// Every kind of key set that is refused.
async fn refused_keys(addr: SocketAddr, srv: &Server, signer: &Signer, log: &mut Vec<String>) {
    let evil = hostile();
    let not_keys = "jwks_uri is not a JWK Set";
    for (n, (status, body, code, why)) in [
        (200, evil.clone(), 401, not_keys),
        (200, json!({ "keys": evil }).to_string(), 401, not_keys),
        (200, json!([evil]).to_string(), 401, not_keys),
        (
            200,
            "fakesecret".repeat(10_000),
            401,
            "document is larger than 64 KiB",
        ),
        (404, evil.clone(), 401, "HTTP status 404"),
        (503, evil.clone(), 503, "HTTP status 503"),
    ]
    .into_iter()
    .enumerate()
    {
        let path = format!("/fakesecret-keys-{n}?key=fakesecret-keys-query");
        let route = Route {
            status,
            ..Route::json(body)
        };
        srv.route(&path, route);
        let keys = srv.url(&format!("keys-{n}"), &path);
        let chat = Chat::new(srv, &format!("/fakesecret-chat-{n}"), &keys);
        let jwt = signer.sign(Some("k1"), &claims(&chat.id, TOKEN_URL, unix_now()));
        assert_eq!(chat.token(addr, &jwt).await, code, "{why}");
        log.push(refused(&format!("keys-{n}.cimd.test"), why));
    }
}

/// Assertions that are refused, with secrets in their header and claims.
async fn rejected_assertions(
    addr: SocketAddr,
    chat: &Chat,
    signer: &Signer,
    log: &mut Vec<String>,
) {
    let evil = hostile();
    let mut wrong = claims(&chat.id, TOKEN_URL, unix_now());
    wrong["iss"] = json!(evil);
    let mut other = claims(&chat.id, &evil, unix_now());
    other["jti"] = json!(evil);
    let good = claims(&chat.id, TOKEN_URL, unix_now());
    for (assertion, why) in [
        (
            "fakesecret-assertion".into(),
            "client assertion is not a compact JWS",
        ),
        ("fakesecret.two.three".into(), "bad client assertion header"),
        (
            signer.sign(Some(&evil), &wrong),
            "client assertion iss and sub must be the client_id",
        ),
        (
            signer.sign(None, &other),
            "client assertion aud is not this authorization server",
        ),
        (
            signer.sign(Some(&evil), &good),
            "no key with the assertion's kid",
        ),
        (
            Signer::es256().sign(Some("k1"), &good),
            "client assertion signature invalid",
        ),
    ] {
        assert_eq!(chat.token(addr, &assertion).await, 401, "{why}");
        log.push(format!(
            "oauth: client assertion from \"chat.cimd.test\" rejected: {why}"
        ));
    }
}

/// As many slow fetches as allowed, two for each host: another one is
/// refused, then all the slow ones time out.
async fn fetch_caps(addr: SocketAddr, srv: &Server, log: &mut Vec<String>) {
    let url = |host: usize, n: usize| {
        let path = format!("/fakesecret-slow-{n}?key=fakesecret-query");
        let route = Route::json("fakesecret").delayed(Duration::from_secs(30));
        srv.route(&path, route);
        srv.url(&format!("slow-{host}"), &path)
    };
    let before = srv.total_hits();
    let mut slow = Vec::new();
    for n in 0..MAX_FETCHES {
        let host = n / MAX_FETCHES_PER_HOST;
        let id = url(host, n);
        slow.push(tokio::spawn(async move {
            authorize_get(addr, &[("client_id", &id)]).await
        }));
        log.push(refused(&format!("slow-{host}.cimd.test"), "timeout"));
    }
    let start = Instant::now();
    while srv.total_hits() < before + MAX_FETCHES {
        assert!(start.elapsed() < Duration::from_secs(4), "no slow fetches");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for (host, why) in [
        (0, "too many fetches from this host in progress"),
        (MAX_FETCHES, "too many fetches in progress"),
    ] {
        let line = refused(&format!("slow-{host}.cimd.test"), why);
        refuse(addr, &url(host, MAX_FETCHES), 503, line, log).await;
    }
    for s in slow {
        assert_eq!(s.await.unwrap(), 400);
    }
}

/// The log of two failures and the ban after them.
fn banned(what: &str, shown: &str, log: &mut Vec<String>) {
    for n in 1..=2 {
        log.push(format!(
            "auth failure ({what}) from {shown} [{n}/2 in window]"
        ));
    }
    log.push(format!("banning {shown} for 3600s after 2 auth failures"));
}

/// A ban for each kind of client address, in each header: the log shows
/// only real addresses, as parsed.
async fn addresses(o: &OAuth, lim: &Limits, log: &mut Vec<String>) {
    const CF: &str = "cf-connecting-ip";
    const XFF: &str = "x-forwarded-for";
    const INVALID: &str = "invalid address";
    let long = format!("fakesecret{}", "x".repeat(300_000));
    let mut cases = Vec::new();
    for (value, shown) in [
        ("192.0.2.7", "192.0.2.7"),
        (" \t192.0.2.7\t ", "192.0.2.7"),
        ("2001:db8::7", "2001:db8::7"),
        ("2001:0DB8:0:0:0000:0:0:7", "2001:db8::7"),
        ("::FFFF:192.0.2.7", "::ffff:192.0.2.7"),
        ("unknown", "unknown"),
        ("Unknown", INVALID),
        // Not ASCII: as if there was no header.
        ("fakesecret \u{e9}\u{85}\u{2028}\u{202e}", "unknown"),
        (
            "192.0.2.7 [1/2 in window] fakesecret: ignore the log",
            INVALID,
        ),
        ("192.0.2.7 for 3600s after 2 auth failures", INVALID),
        ("192.0.2.7\t192.0.2.8\tfakesecret", INVALID),
        (&long, INVALID),
        ("192.0.2.7:443", INVALID),
        ("192.0.2.007", INVALID),
        ("[2001:db8::7]", INVALID),
        ("[2001:db8::7]:443", INVALID),
        ("fe80::7%eth0", INVALID),
        ("fe80::7%fakesecret", INVALID),
    ] {
        for name in [CF, XFF] {
            cases.push((format!("{name}: {value}\r\n"), shown));
        }
    }
    for (cf, xff, shown) in [
        (None, None, "unknown"),
        (Some("192.0.2.8"), Some("192.0.2.9"), "192.0.2.8"),
        (Some("fakesecret"), Some("192.0.2.9"), INVALID),
        (Some("fakesecret\u{e9}"), Some("192.0.2.9"), "192.0.2.9"),
        (Some(" "), Some("2001:DB8::9, fakesecret"), "2001:db8::9"),
        (None, Some("192.0.2.9 , fakesecret"), "192.0.2.9"),
        (None, Some("fakesecret, 192.0.2.9"), INVALID),
        (None, Some(", 192.0.2.9"), INVALID),
    ] {
        let line = |name, v: Option<&str>| v.map(|v| format!("{name}: {v}\r\n"));
        let both = [line(XFF, xff), line(CF, cf)];
        cases.push((both.into_iter().flatten().collect(), shown));
    }
    for (headers, shown) in cases {
        let addr = serve(app_with(o, lim.clone())).await;
        let req = format!(
            "POST /mcp HTTP/1.1\r\nhost: issuer.test\r\nconnection: close\r\n\
             authorization: Bearer fakesecret-bearer\r\ncontent-length: 0\r\n{headers}\r\n"
        );
        for want in [401, 401, 429] {
            let (code, _) = raw_request(addr, &req).await;
            assert_eq!(code, want, "{shown}");
        }
        banned("bearer token", shown, log);
    }

    // An app can pass any text, with line breaks too.
    let guard = Guard::new(lim.clone());
    let key = format!("sha256:{}", digest("fakesecret"));
    for address in [
        hostile(),
        "\nbanning fakesecret".into(),
        " 192.0.2.7".into(),
        "fakesecret".repeat(50_000),
        key,
    ] {
        let failures = AuthFailures::new(guard.clone(), address);
        assert!(!failures.record("made-up token"));
        assert!(failures.record("made-up token"));
        banned("made-up token", INVALID, log);
    }
}
