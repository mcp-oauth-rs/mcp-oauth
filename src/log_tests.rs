//! Nothing secret in the output: neither what clients send nor the
//! credentials issued here. The test runs itself again as a child process,
//! which serves complete apps on loopback and sends them requests full of
//! made-up secrets, with the logs of the dependencies at trace level; the
//! parent reads all the child wrote on stdout and stderr.

use crate::cimd::{
    Cimd,
    tests::{CHATGPT, CHATGPT_DOC, CLAUDE, CLAUDE_DOC},
};
use crate::flow_tests::{app_with, authorize, challenge, exchange, form, send};
use crate::oauth::tests::{TEST_USER, config, tmp_dir};
use crate::test_https::{LocalResolver, Route, Server, ca};
use crate::{Limits, OAuth};
use axum::Router;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use std::fmt::{Debug, Write};
use std::net::SocketAddr;
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Set in the child: the directory for its state and [`ISSUED`].
const CHILD: &str = "MCP_OAUTH_LOG_TEST_DIR";
/// The credentials the child was issued, one per line, for the parent.
const ISSUED: &str = "issued";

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
    let _ = std::fs::remove_dir_all(&dir);
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "the child failed:\n{text}");

    let basic = STANDARD.encode(BASIC);
    let mut secrets = vec![PREFIX, &basic[..12]];
    secrets.extend(ENCODED.iter().flat_map(|(_, forms)| forms.iter()));
    assert_eq!(issued.lines().count(), 7, "credentials issued to the child");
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
        "log reqwest::connect: starting new connection",
        "tracing hyper_util::",
        "auth failure (bearer token) from 192.0.2.1 ",
        "auth failure (oauth client secret) from 192.0.2.1 ",
        "auth failure (oauth client assertion) from 192.0.2.1 ",
        "auth failure (oauth enrolment code) from 192.0.2.1 ",
        "auth failure (oauth PKCE verifier) from ",
        "banning 192.0.2.1 for ",
        "oauth: client metadata from \"127.0.0.1\" refused: ",
        "oauth: client metadata from \"gone.cimd.test\" refused: ",
        "oauth: client from \"down.cimd.test\": ",
        "oauth: client assertion for https://chat.cimd.test:",
        "oauth: enrolment code refused for \"(unknown address)\": ",
        "oauth: enrolment code refused for \"owner@example.org\": ",
        ", client_secret_post, chatgpt.com claude.ai)",
        "signed in with an enrolment code for client ",
        "oauth: owner@example.org authorized client ",
        "oauth: authorization code replay, revoking family ",
        "oauth: refresh token reuse, revoking family ",
        "oauth: dynamic client registration closed ",
        "oauth: client_id from \"other.cimd.test\" is not in the CIMD allowlist",
        "was registered by DCR, which is closed; new authorizations",
        "was registered by DCR, which is closed; grant refused",
        "was registered by DCR, which is closed; authorization_code refused",
    ] {
        assert!(text.contains(part), "no {part:?} in:\n{text}");
    }
    let lines = |part: &str| text.lines().filter(|l| l.contains(part)).count();
    assert_eq!(
        lines("is not in the CIMD allowlist"),
        2,
        "authorize and token"
    );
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
    tracing::subscriber::set_global_default(Trace).unwrap();
    log::trace!(target: "capture", "works");
    tracing::trace!(target: "capture", "works");

    let srv = Server::start().await;
    let oauth = |allowlist| {
        let mut c = config(&dir.join("state"));
        c.cimd_allowlist = allowlist;
        let cimd = Cimd::new_http_for_tests(c.redirect_patterns.clone(), LocalResolver, ca());
        OAuth::with_cimd(c, cimd).unwrap()
    };
    // A public client and one with private_key_jwt; nothing else answers
    // 200 on the metadata server.
    let page = srv.url("claude", "/claude");
    srv.route("/claude", Route::json(CLAUDE_DOC.replace(CLAUDE, &page)));
    let chat = srv.url("chat", "/chat");
    srv.route("/chat", Route::json(CHATGPT_DOC.replace(CHATGPT, &chat)));
    let secret_path = "/fakesecret-metadata/doc?key=fakesecret-metadata-query";
    let gone = srv.url("gone", secret_path);
    let down = srv.url("down", "/fakesecret-down?key=fakesecret-down-query");
    srv.route(
        "/fakesecret-down?key=fakesecret-down-query",
        Route {
            status: 503,
            ..Route::json("")
        },
    );

    let open = oauth(None);
    let app = app_with(&open, limits());
    let addr = serve(app.clone()).await;
    unknown_paths(addr).await;
    mcp_route(addr).await;
    let (dcr, client_secret) = register(addr).await;
    authorize_route(addr, &page, &gone).await;
    login(addr, &open, &page).await;
    token_route(addr, &dcr, &chat, &down).await;
    let mut issued = flow(&app, &open, &page).await;
    issued.push(client_secret);

    // The same state with an allowlist: registration is closed.
    let closed = oauth(Some(vec![page.clone()]));
    let addr = serve(app_with(&closed, limits())).await;
    allowlist(addr, &dcr, &srv.url("other", secret_path)).await;

    // A ban, by unknown paths.
    let lim = Limits {
        max_failures: 2,
        count_unknown_path: Some(|_, _| true),
        ..limits()
    };
    let addr = serve(app_with(&closed, lim)).await;
    for want in [404, 404, 429] {
        let (code, _) = raw(addr, "GET", "/mcp/t/fakesecret-ban", "", "").await;
        assert_eq!(code, want);
    }
    std::fs::write(dir.join(ISSUED), issued.join("\n")).unwrap();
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
async fn register(addr: SocketAddr) -> (String, String) {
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
        "client_name": "Test client",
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
    (s("client_id"), s("client_secret"))
}

async fn authorize_route(addr: SocketAddr, page: &str, gone: &str) {
    for id in [
        "fakesecret-client-id",
        "https://127.0.0.1/fakesecret-ip?key=fakesecret-ip-query",
        "https://user:fakesecret-userinfo@claude.cimd.test/doc",
        gone,
    ] {
        let code = authorize_get(addr, &[("client_id", id), ("state", "fakesecret-state")]).await;
        assert_eq!(code, 400);
    }
    let cb = "https://claude.ai/api/mcp/auth_callback";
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

async fn token_route(addr: SocketAddr, dcr: &str, chat: &str, down: &str) {
    let url = "/oauth/token?key=fakesecret-token-query";
    let secrets = [
        ("code", "fakesecret-auth-code"),
        ("code_verifier", "fakesecret-verifier"),
        ("refresh_token", "fakesecret-refresh"),
        ("redirect_uri", "https://x.test/fakesecret-token-redirect"),
        ("grant_type", "fakesecret-grant-type"),
        ("client_secret", "fakesecret-client-secret"),
    ];
    for (id, want) in [("fakesecret-client", 401), (dcr, 401), (down, 503)] {
        let mut pairs = secrets.to_vec();
        pairs.push(("client_id", id));
        assert_eq!(post(addr, url, "", &pairs).await, want);
    }
    let basic = format!("authorization: Basic {}\r\n", STANDARD.encode(BASIC));
    assert_eq!(post(addr, url, &basic, &secrets).await, 401);
    for assertion in ["fakesecret-assertion", "fakesecret.two.three"] {
        let mut pairs = secrets.to_vec();
        pairs.extend([
            ("client_id", chat),
            ("client_assertion", assertion),
            ("client_assertion_type", crate::jwt::ASSERTION_TYPE),
        ]);
        assert_eq!(post(addr, url, "", &pairs).await, 401);
    }
    let revoke = [("token", "fakesecret-revoked")];
    assert_eq!(post(addr, "/oauth/revoke", "", &revoke).await, 200);
}

/// Three authorizations: a wrong PKCE verifier, a replayed code, a reused
/// refresh token. Returns the codes and tokens issued.
async fn flow(app: &Router, o: &OAuth, page: &str) -> Vec<String> {
    let cb = "https://claude.ai/api/mcp/auth_callback";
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

async fn allowlist(addr: SocketAddr, dcr: &str, other: &str) {
    for id in [other, dcr] {
        let code = authorize_get(addr, &[("client_id", id), ("state", "fakesecret-state")]).await;
        assert_eq!(code, 400);
    }
    for (id, grant) in [
        (other, "refresh_token"),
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
