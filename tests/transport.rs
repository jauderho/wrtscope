//! Transport against a mock ubus server on 127.0.0.1.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rcgen::{CertifiedKey, KeyPair, generate_simple_self_signed};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey as ServerKey;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wrtscope::record::FetchOutcome;
use wrtscope::registry::Source;
use wrtscope::transport::{
    ConnectError, DeviceAccess, Fetcher, MAX_RESPONSE_BYTES, Session, TlsPolicy, parse_base_url,
};
use wrtscope::types::IfName;

const SID: &str = "0123456789abcdef0123456789abcdef";
const PASSWORD: &str = "hunter2-very-secret";

/// What the mock does with one request.
enum Action {
    /// JSON body; `$ID` becomes the request id.
    Json(String),
    /// Bytes written as they are, then the connection closes.
    Raw(Vec<u8>),
    /// Headers and a body that never ends.
    Flood {
        chunked: bool,
    },
    Hang,
}

#[derive(Default)]
struct Seen {
    requests: Mutex<Vec<Value>>,
    flooded: AtomicUsize,
    flood_ended: AtomicBool,
}

impl Seen {
    fn count(&self, method: &str) -> usize {
        let requests = self.requests.lock().unwrap();
        requests.iter().filter(|r| r["params"][2] == method).count()
    }
}

struct Mock {
    url: String,
    seen: Arc<Seen>,
}

type Handler = Arc<dyn Fn(&Value) -> Action + Send + Sync>;

trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

fn serve(tls: Option<Arc<ServerConfig>>, handler: Handler) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let scheme = if tls.is_some() { "https" } else { "http" };
    let seen = Arc::new(Seen::default());
    let shared = seen.clone();
    thread::spawn(move || {
        for tcp in listener.incoming() {
            let tcp: TcpStream = tcp.unwrap();
            let (tls, handler, seen) = (tls.clone(), handler.clone(), shared.clone());
            thread::spawn(move || {
                let stream: Box<dyn Stream> = match tls {
                    Some(c) => Box::new(StreamOwned::new(ServerConnection::new(c).unwrap(), tcp)),
                    None => Box::new(tcp),
                };
                connection(stream, &handler, &seen);
            });
        }
    });
    Mock {
        url: format!("{scheme}://127.0.0.1:{port}"),
        seen,
    }
}

fn connection(stream: Box<dyn Stream>, handler: &Handler, seen: &Seen) {
    let mut reader = BufReader::new(stream);
    loop {
        let mut length = 0;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            if line == "\r\n" {
                break;
            }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                length = v.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        let request: Value = serde_json::from_slice(&body).unwrap();
        seen.requests.lock().unwrap().push(request.clone());
        let out = reader.get_mut();
        match handler(&request) {
            Action::Json(body) => {
                let body = body.replace("$ID", &request["id"].to_string());
                let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
                if out.write_all(format!("{head}{body}").as_bytes()).is_err() {
                    return;
                }
                let _ = out.flush();
            }
            Action::Raw(bytes) => {
                let _ = out.write_all(&bytes);
                let _ = out.flush();
                return;
            }
            Action::Flood { chunked } => {
                let head = if chunked {
                    "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_string()
                } else {
                    format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", u32::MAX)
                };
                let _ = out.write_all(head.as_bytes());
                let block = vec![b' '; 65536];
                loop {
                    let ok = if chunked {
                        out.write_all(b"10000\r\n")
                            .and_then(|()| out.write_all(&block))
                            .and_then(|()| out.write_all(b"\r\n"))
                    } else {
                        out.write_all(&block)
                    };
                    if ok.is_err() || out.flush().is_err() {
                        seen.flood_ended.store(true, Ordering::SeqCst);
                        return;
                    }
                    seen.flooded.fetch_add(block.len(), Ordering::SeqCst);
                }
            }
            Action::Hang => {
                thread::sleep(Duration::from_secs(20));
                return;
            }
        }
    }
}

fn result(value: Value) -> Action {
    Action::Json(
        json!({"jsonrpc": "2.0", "id": "$ID", "result": value})
            .to_string()
            .replace("\"$ID\"", "$ID"),
    )
}

fn login_ok(acls: Value) -> Action {
    result(json!([0, {"ubus_rpc_session": SID, "acls": acls}]))
}

/// Logs in and destroys normally; every other call gets `other()`.
fn device(other: impl Fn() -> Action + Send + Sync + 'static) -> Handler {
    Arc::new(move |r| match r["params"][2].as_str() {
        Some("login") => login_ok(json!({})),
        Some("destroy") => result(json!([0])),
        _ => other(),
    })
}

fn access(url: &str, tls: TlsPolicy) -> DeviceAccess {
    DeviceAccess {
        url: parse_base_url(url, true).unwrap(),
        username: "wrtscope".into(),
        password: PASSWORD.into(),
        tls,
        timeout: Duration::from_secs(5),
    }
}

fn fetch_once(
    action: impl Fn() -> Action + Send + Sync + 'static,
) -> (FetchOutcome, Option<Value>) {
    let mock = serve(None, device(action));
    let session = Session::connect(&access(&mock.url, TlsPolicy::Verify)).unwrap();
    let got = session.fetch(&Source::SystemInfo);
    assert_eq!(got.record.source, "system.info");
    assert!(got.record.sent_ms.is_some());
    (got.record.outcome, got.body)
}

fn reason(outcome: &FetchOutcome) -> &str {
    match outcome {
        FetchOutcome::Failed { reason } => reason,
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[test]
fn login_request_and_reply() {
    let mock = serve(None, device(|| result(json!([0, {"uptime": 1}]))));
    let session = Session::connect(&access(&mock.url, TlsPolicy::Verify)).unwrap();
    let got = session.fetch(&Source::SystemInfo);
    assert_eq!(got.body, Some(json!({"uptime": 1})));
    let requests = mock.seen.requests.lock().unwrap().clone();
    assert_eq!(
        requests[0]["params"],
        json!(["0".repeat(32), "session", "login",
               {"username": "wrtscope", "password": PASSWORD, "timeout": 300}])
    );
    assert_eq!(requests[1]["params"], json!([SID, "system", "info", {}]));
    assert_eq!(requests[1]["method"], "call");
    let shown = format!("{session:?} {got:?}");
    assert!(!shown.contains(SID) && !shown.contains(PASSWORD));
}

#[test]
fn login_refused_and_bad_replies() {
    let cases: [(Value, bool); 5] = [
        (json!([6]), true),
        (json!([0, {"ubus_rpc_session": "abc", "acls": {}}]), false),
        (json!([0, {"ubus_rpc_session": "z".repeat(32)}]), false),
        (json!([0]), false),
        (json!([9]), false),
    ];
    for (reply, refused) in cases {
        let mock = serve(None, Arc::new(move |_| result(reply.clone())));
        let a = access(&mock.url, TlsPolicy::Verify);
        let error = Session::connect(&a).unwrap_err();
        if refused {
            assert_eq!(error, ConnectError::LoginRefused);
        } else {
            assert!(matches!(error, ConnectError::Unreachable(_)), "{error:?}");
        }
        let shown = format!("{a:?} {error:?} {error}");
        assert!(!shown.contains(PASSWORD));
        assert_eq!(mock.seen.count("destroy"), 0);
    }
}

#[test]
fn outcome_mapping() {
    for code in [3, 4, 5] {
        assert_eq!(
            fetch_once(move || result(json!([code]))).0,
            FetchOutcome::Absent
        );
    }
    assert_eq!(fetch_once(|| result(json!([6]))).0, FetchOutcome::Denied);
    for code in [1, 2, 7, 10] {
        let (outcome, body) = fetch_once(move || result(json!([code])));
        assert!(!reason(&outcome).is_empty() && body.is_none());
    }
    let rpc = |code: i64| {
        fetch_once(move || {
            Action::Json(format!(
                r#"{{"jsonrpc":"2.0","id":$ID,"error":{{"code":{code},"message":"SECRETBODY"}}}}"#
            ))
        })
        .0
    };
    assert_eq!(rpc(-32002), FetchOutcome::Denied);
    assert_eq!(rpc(-32000), FetchOutcome::Absent);
    assert!(!reason(&rpc(-32603)).contains("SECRETBODY"));
    assert_eq!(
        fetch_once(|| result(json!([0]))),
        (FetchOutcome::Ok, Some(json!({})))
    );
}

/// uhttpd adds the session to the arguments, and the status call of OpenWrt 25.12 refuses it.
#[test]
fn the_wireless_status_has_a_second_call() {
    let run = |first: Value, second: Value| {
        let mock = serve(
            None,
            Arc::new(
                move |r| match (r["params"][1].as_str(), r["params"][2].as_str()) {
                    (_, Some("login")) => login_ok(json!({})),
                    (_, Some("destroy")) => result(json!([0])),
                    (Some("network.wireless"), Some("status")) => result(first.clone()),
                    (Some("luci-rpc"), Some("getWirelessDevices")) => result(second.clone()),
                    other => panic!("{other:?}"),
                },
            ),
        );
        let session = Session::connect(&access(&mock.url, TlsPolicy::Verify)).unwrap();
        let got = session.fetch(&Source::WirelessStatus);
        assert_eq!(got.record.source, "network.wireless.status");
        (got, mock.seen.count("getWirelessDevices"))
    };
    let radio = json!({"radio0": {"up": true}});
    let (got, calls) = run(json!([2]), json!([0, radio]));
    assert_eq!((got.record.outcome, calls), (FetchOutcome::Ok, 1));
    assert_eq!(got.body, Some(radio.clone()));
    // Any other answer stands.
    for (first, outcome) in [
        (json!([0, radio]), FetchOutcome::Ok),
        (json!([4]), FetchOutcome::Absent),
        (json!([6]), FetchOutcome::Denied),
    ] {
        let (got, calls) = run(first, json!([0, {}]));
        assert_eq!((got.record.outcome, calls), (outcome, 0));
    }
    // The device has Wi-Fi, so a missing second call must not look like a device without it.
    for code in [3, 4, 5, 6] {
        let (got, _) = run(json!([2]), json!([code]));
        assert!(
            reason(&got.record.outcome).contains("rpcd-mod-luci"),
            "{code}"
        );
        assert!(got.body.is_none());
    }
    let (got, _) = run(json!([2]), json!([2]));
    assert_eq!(reason(&got.record.outcome), "ubus status 2");
}

#[test]
fn bad_replies_fail_without_quoting_them() {
    let bodies = [
        r#"{"jsonrpc":"2.0","id":99999,"result":[0,{}]}"#,
        r#"{"jsonrpc":"2.0","id":$ID,"result":[0,{"SECRETBODY"#,
        r#"{"jsonrpc":"2.0","id":$ID,"result":["SECRETBODY"]}"#,
        r#"{"jsonrpc":"2.0","id":$ID,"result":[0,"SECRETBODY"]}"#,
        r#"{"jsonrpc":"2.0","id":$ID}"#,
        "SECRETBODY",
    ];
    for body in bodies {
        let (outcome, _) = fetch_once(move || Action::Json(body.into()));
        assert!(!reason(&outcome).contains("SECRETBODY"), "{body}");
    }
    let (outcome, _) = fetch_once(|| {
        Action::Raw(b"HTTP/1.1 500 SECRETBODY\r\ncontent-length: 0\r\n\r\n".to_vec())
    });
    assert_eq!(reason(&outcome), "HTTP status 500");
    let (outcome, _) = fetch_once(|| {
        Action::Raw(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{\"id\"".to_vec())
    });
    reason(&outcome);
}

#[test]
fn redirect_is_not_followed() {
    let target = serve(None, device(|| result(json!([0]))));
    let location = format!("{}/ubus", target.url);
    for status in [302, 307] {
        let location = location.clone();
        let (outcome, _) = fetch_once(move || {
            Action::Raw(
                format!(
                    "HTTP/1.1 {status} Found\r\nlocation: {location}\r\ncontent-length: 0\r\n\r\n"
                )
                .into_bytes(),
            )
        });
        assert_eq!(reason(&outcome), format!("HTTP status {status}"));
    }
    assert!(target.seen.requests.lock().unwrap().is_empty());
}

#[test]
fn oversized_replies_are_refused_early() {
    for chunked in [false, true] {
        let mock = serve(None, device(move || Action::Flood { chunked }));
        let session = Session::connect(&access(&mock.url, TlsPolicy::Verify)).unwrap();
        let got = session.fetch(&Source::SystemInfo);
        assert_eq!(reason(&got.record.outcome), "reply is too large");
        // The flood has no end of its own: it stops only when the client closes.
        let started = Instant::now();
        while !mock.seen.flood_ended.load(Ordering::SeqCst) {
            assert!(started.elapsed() < Duration::from_secs(5), "{chunked}");
            thread::sleep(Duration::from_millis(5));
        }
        // Socket buffers alone can hold as much as the limit.
        let sent = mock.seen.flooded.load(Ordering::SeqCst) as u64;
        assert!(sent < 4 * MAX_RESPONSE_BYTES, "{chunked} {sent}");
    }
}

#[test]
fn hang_times_out() {
    let mock = serve(None, device(|| Action::Hang));
    let mut a = access(&mock.url, TlsPolicy::Verify);
    a.timeout = Duration::from_millis(500);
    let session = Session::connect(&a).unwrap();
    let started = Instant::now();
    let got = session.fetch(&Source::SystemInfo);
    assert_eq!(reason(&got.record.outcome), "timed out");
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(got.record.elapsed_ms >= 400);
}

#[test]
fn session_is_destroyed_exactly_once() {
    for close in [true, false] {
        let mock = serve(None, device(|| result(json!([0]))));
        let session = Session::connect(&access(&mock.url, TlsPolicy::Verify)).unwrap();
        if close {
            session.close();
        } else {
            drop(session);
        }
        assert_eq!(mock.seen.count("destroy"), 1);
        let requests = mock.seen.requests.lock().unwrap();
        assert_eq!(requests[1]["params"][0], SID);
    }
}

#[test]
fn drop_ignores_a_dead_device() {
    let mock = serve(
        None,
        Arc::new(|r| match r["params"][2].as_str() {
            Some("login") => login_ok(json!({})),
            _ => Action::Hang,
        }),
    );
    let session = Session::connect(&access(&mock.url, TlsPolicy::Verify)).unwrap();
    let started = Instant::now();
    drop(session);
    assert!(started.elapsed() < Duration::from_secs(4));
}

fn grants(acls: Value) -> Vec<String> {
    let mock = serve(
        None,
        Arc::new(move |r| match r["params"][2].as_str() {
            Some("login") => login_ok(acls.clone()),
            _ => result(json!([0])),
        }),
    );
    Session::connect(&access(&mock.url, TlsPolicy::Verify))
        .unwrap()
        .write_grants()
}

#[test]
fn own_acl_and_session_functions_are_read_only() {
    let mut ubus = wrtscope::registry::acl(true, None)["wrtscope"]["read"]["ubus"].clone();
    ubus["session"] = json!(["access", "destroy", "login", "get", "list"]);
    ubus["hostapd.phy0-ap0"] = json!(["get_status", "get_clients"]);
    assert!(
        grants(json!({
            "ubus": ubus,
            "uci": {"wireless": ["read"]},
            "file": {"/proc/stat": ["read"]},
            "access-group": {"wrtscope": ["read"], "unauthenticated": ["read"]},
        }))
        .is_empty()
    );
}

#[test]
fn missing_reads_are_listed() {
    let missing = |acls: Value| {
        let mock = serve(
            None,
            Arc::new(move |r| match r["params"][2].as_str() {
                Some("login") => login_ok(acls.clone()),
                _ => result(json!([0])),
            }),
        );
        let session = Session::connect(&access(&mock.url, TlsPolicy::Verify)).unwrap();
        session.missing_reads(Some("192.0.2.1".parse().unwrap()))
    };
    // The reply of rpcd has a list of functions for each UCI package.
    let own = |ping: Option<&str>| {
        let acl = wrtscope::registry::acl(false, ping.map(|p| p.parse().unwrap()));
        let read = acl["wrtscope"]["read"].clone();
        let packages = read["uci"].as_array().unwrap().iter();
        let uci: serde_json::Map<String, Value> = packages
            .map(|p| (p.as_str().unwrap().to_string(), json!(["read"])))
            .collect();
        json!({"ubus": read["ubus"], "file": read["file"], "uci": uci})
    };
    let none = Vec::<String>::new();
    assert_eq!(missing(own(Some("192.0.2.1"))), none);
    let all = json!({"*": ["*"]});
    assert_eq!(missing(json!({"ubus": all, "file": all, "uci": all})), none);
    // The ping was added to the config later.
    assert_eq!(
        missing(own(None)),
        [
            "ubus file exec",
            "file /bin/ping -c 5 -W 2 -q 192.0.2.1 exec"
        ]
    );
    // An older file, and patterns.
    let mut old = own(Some("192.0.2.1"));
    old["ubus"].as_object_mut().unwrap().remove("poe");
    old["ubus"]["system"] = json!(["boar*"]);
    old["uci"].as_object_mut().unwrap().remove("mwan3");
    old["uci"]["wireless"] = json!(["write"]);
    old["file"].as_object_mut().unwrap().remove("/proc/stat");
    assert_eq!(
        missing(old.clone()),
        [
            "ubus poe info",
            "ubus system info",
            "file /proc/stat read",
            "uci wireless read",
            "uci mwan3 read"
        ]
    );
    old["file"]["/pr*t"] = json!(["read"]);
    old["ubus"]["*o*"] = json!(["info"]);
    old["ubus"]["sys*em"] = json!(["info"]);
    old["uci"]["*3"] = json!(["read"]);
    old["uci"]["wire*lesss"] = json!(["read"]);
    assert_eq!(missing(old), ["uci wireless read"]);
    // rpcd did not load the file, or the reply has no list.
    for acls in [
        json!({"ubus": {"session": ["access", "login"]}}),
        Value::Null,
    ] {
        let list = missing(acls);
        assert!(list.contains(&"ubus system info".to_string()) && list.len() > 50);
    }
}

#[test]
fn write_grants_are_listed_sorted() {
    let got = grants(json!({
        "ubus": {
            "uci": ["set", "get"],
            "*": ["get"],
            "system": ["*", "reboot", "board", "board"],
            "hostapd.*": ["get_status", "del_client", "*"],
            "host*": ["get_status"],
            "session": ["set"],
        },
        "uci": {"wireless": ["write", "read"]},
        "file": {"/etc/x": ["write", "exec", "read"]},
        "access-group": {"luci": ["write", "read"]},
        "cgi-io": {"upload": ["write"], "backup": ["read"], "download": ["read"]},
        "new-scope": {"a": ["read"]},
        "odd": 1,
    }));
    let expected = [
        "access-group luci write",
        "cgi-io backup read",
        "cgi-io upload write",
        "file /etc/x exec",
        "file /etc/x write",
        "new-scope a read",
        "odd * unreadable",
        "ubus * get",
        "ubus host* get_status",
        "ubus hostapd.* *",
        "ubus hostapd.* del_client",
        "ubus session set",
        "ubus system *",
        "ubus system reboot",
        "ubus uci set",
        "uci wireless write",
    ];
    assert_eq!(got, expected);
    assert_eq!(grants(Value::Null), ["acls * unreadable"]);
}

#[test]
fn base_urls() {
    for (raw, out) in [
        ("https://192.168.1.1", "https://192.168.1.1/"),
        ("https://ap.lan:8443/", "https://ap.lan:8443/"),
        ("https://[fd00::1]", "https://[fd00::1]/"),
        ("https://[::1]:8443", "https://[::1]:8443/"),
    ] {
        assert_eq!(parse_base_url(raw, false).unwrap().to_string(), out);
    }
    assert!(parse_base_url("http://ap.lan", false).is_err());
    assert!(parse_base_url("http://ap.lan", true).is_ok());
    for raw in [
        "",
        "ap.lan",
        "ftp://ap.lan",
        "https://",
        "https://root:hunter2@ap.lan",
        "https://ap.lan/ubus",
        "https://ap.lan//",
        "https://ap.lan?a=1",
        "https://ap.lan#x",
        "https://ap.lan:",
        "https://ap.lan:0",
        "https://ap.lan:99999",
        "https://[zz]",
        "https://a b",
    ] {
        let error = parse_base_url(raw, true).unwrap_err();
        assert!(!error.contains("hunter2"), "{raw}");
    }
}

#[test]
fn ipv6_host_connects() {
    // Skip where the host has no IPv6 loopback.
    let Ok(listener) = TcpListener::bind("[::1]:0") else {
        return;
    };
    let url = format!("https://[::1]:{}", listener.local_addr().unwrap().port());
    let config = server(&identity(), None);
    let handler = device(|| result(json!([0])));
    thread::spawn(move || {
        for tcp in listener.incoming() {
            let tls = ServerConnection::new(config.clone()).unwrap();
            let stream = StreamOwned::new(tls, tcp.unwrap());
            connection(Box::new(stream), &handler, &Seen::default());
        }
    });
    let pin = pin_of(&identity_cert());
    Session::connect(&access(&url, TlsPolicy::Pin(pin))).unwrap();
}

// TLS

type Identity = CertifiedKey<KeyPair>;

/// One certificate for the whole test run, so that a pin can be computed up front.
fn identity_cert() -> CertificateDer<'static> {
    identity().cert.der().clone()
}

fn identity() -> Arc<Identity> {
    static ID: std::sync::OnceLock<Arc<Identity>> = std::sync::OnceLock::new();
    ID.get_or_init(|| Arc::new(generate_simple_self_signed(vec!["router.invalid".into()]).unwrap()))
        .clone()
}

fn pin_of(cert: &CertificateDer<'_>) -> [u8; 32] {
    Sha256::digest(cert.as_ref()).into()
}

#[derive(Debug)]
struct Fixed(Arc<ServerKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<ServerKey>> {
        Some(self.0.clone())
    }
}

/// Serves `id`'s certificate, signing with `signer` if given.
fn server(id: &Identity, signer: Option<&KeyPair>) -> Arc<ServerConfig> {
    server_with(id, signer, rustls::ALL_VERSIONS)
}

fn server_with(
    id: &Identity,
    signer: Option<&KeyPair>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    let key = signer.unwrap_or(&id.signing_key);
    let key = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    let signing = aws_lc_rs::sign::any_supported_type(&key).unwrap();
    // `ServerKey::new` does not check that the key belongs to the certificate.
    let certified = ServerKey::new(vec![id.cert.der().clone()], signing);
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(Fixed(Arc::new(certified))));
    Arc::new(config)
}

#[test]
fn correct_pin_and_insecure_are_accepted() {
    let pin = pin_of(&identity_cert());
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let config = server_with(&identity(), None, &[version]);
        let mock = serve(
            Some(config),
            device(|| result(json!([0, {"a": "x".repeat(100_000)}]))),
        );
        for policy in [TlsPolicy::Pin(pin), TlsPolicy::Insecure] {
            let session = Session::connect(&access(&mock.url, policy)).unwrap();
            for _ in 0..3 {
                assert_eq!(
                    session.fetch(&Source::SystemInfo).record.outcome,
                    FetchOutcome::Ok
                );
            }
        }
    }
}

#[test]
fn wrong_pin_is_refused_with_the_fingerprint() {
    let mock = serve(
        Some(server(&identity(), None)),
        device(|| result(json!([0]))),
    );
    let mut pin = pin_of(&identity_cert());
    let hex: String = pin.iter().map(|b| format!("{b:02x}")).collect();
    pin[31] ^= 1;
    let error = Session::connect(&access(&mock.url, TlsPolicy::Pin(pin))).unwrap_err();
    let ConnectError::Certificate(why) = &error else {
        panic!("{error:?}");
    };
    assert!(why.contains(&hex), "{why}");
    assert!(mock.seen.requests.lock().unwrap().is_empty());
}

#[test]
fn pinned_certificate_with_another_private_key_is_refused() {
    let other = KeyPair::generate().unwrap();
    let pin = pin_of(&identity_cert());
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let config = server_with(&identity(), Some(&other), &[version]);
        let mock = serve(Some(config), device(|| result(json!([0]))));
        let error = Session::connect(&access(&mock.url, TlsPolicy::Pin(pin))).unwrap_err();
        assert_eq!(error, ConnectError::Certificate("bad signature".into()));
        assert!(mock.seen.requests.lock().unwrap().is_empty());
    }
}

#[test]
fn self_signed_is_refused_under_verify() {
    let mock = serve(
        Some(server(&identity(), None)),
        device(|| result(json!([0]))),
    );
    let error = Session::connect(&access(&mock.url, TlsPolicy::Verify)).unwrap_err();
    assert!(matches!(error, ConnectError::Certificate(_)), "{error:?}");
    assert!(mock.seen.requests.lock().unwrap().is_empty());
}

#[test]
fn pin_over_plain_http_is_refused() {
    let mock = serve(None, device(|| result(json!([0]))));
    let error = Session::connect(&access(&mock.url, TlsPolicy::Pin([0; 32]))).unwrap_err();
    assert!(matches!(error, ConnectError::Unreachable(_)));
    assert!(mock.seen.requests.lock().unwrap().is_empty());
}

#[test]
fn a_scan_outlasts_the_configured_limit() {
    let mock = serve(
        None,
        device(|| {
            thread::sleep(Duration::from_millis(600));
            result(json!([0, {"results": []}]))
        }),
    );
    let mut short = access(&mock.url, TlsPolicy::Verify);
    short.timeout = Duration::from_millis(300);
    let session = Session::connect(&short).unwrap();
    let ifname = IfName::parse("w0").unwrap();
    let scan = session.fetch(&Source::IwinfoScan(ifname.clone()));
    assert_eq!(scan.record.outcome, FetchOutcome::Ok);
    let info = session.fetch(&Source::IwinfoInfo(ifname));
    assert!(matches!(info.record.outcome, FetchOutcome::Failed { .. }));
}

/// The connection breaks for the first `breaks` requests with this method.
fn breaking(method: &'static str, breaks: usize) -> Mock {
    let left = AtomicUsize::new(breaks);
    serve(
        None,
        Arc::new(move |r| {
            let hit = r["params"][2] == method;
            let less = |n: usize| n.checked_sub(1);
            if hit
                && left
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, less)
                    .is_ok()
            {
                return Action::Raw(Vec::new());
            }
            match r["params"][2].as_str() {
                Some("login") => login_ok(json!({})),
                _ => result(json!([0, {}])),
            }
        }),
    )
}

#[test]
fn a_read_is_sent_once_more_when_the_connection_breaks() {
    let read = |mock: &Mock, source: Source| {
        let session = Session::connect(&access(&mock.url, TlsPolicy::Verify)).unwrap();
        session.fetch(&source).record.outcome
    };
    let once = breaking("board", 1);
    assert_eq!(read(&once, Source::SystemBoard), FetchOutcome::Ok);
    assert_eq!(once.seen.count("board"), 2);
    let always = breaking("board", 9);
    let outcome = read(&always, Source::SystemBoard);
    assert!(matches!(outcome, FetchOutcome::Failed { .. }));
    assert_eq!(always.seen.count("board"), 2);
    let login = breaking("login", 1);
    assert_eq!(read(&login, Source::SystemBoard), FetchOutcome::Ok);
    assert_eq!(login.seen.count("login"), 2);
}

#[test]
fn a_scan_a_ping_and_a_late_answer_are_not_sent_again() {
    let ifname = IfName::parse("w0").unwrap();
    let ping = Source::Ping("192.0.2.1".parse().unwrap());
    for (method, source) in [("scan", Source::IwinfoScan(ifname)), ("exec", ping)] {
        let mock = breaking(method, 1);
        let session = Session::connect(&access(&mock.url, TlsPolicy::Verify)).unwrap();
        let outcome = session.fetch(&source).record.outcome;
        assert!(matches!(outcome, FetchOutcome::Failed { .. }), "{method}");
        assert_eq!(mock.seen.count(method), 1);
    }
    let mock = serve(None, device(|| Action::Hang));
    let mut short = access(&mock.url, TlsPolicy::Verify);
    short.timeout = Duration::from_millis(300);
    let session = Session::connect(&short).unwrap();
    session.fetch(&Source::SystemBoard);
    assert_eq!(mock.seen.count("board"), 1);
}

#[test]
fn a_refused_scan_gives_one_warning_and_a_normal_collect_sends_none() {
    let refuse = Arc::new(AtomicBool::new(false));
    let refused = refuse.clone();
    let mock = serve(
        None,
        Arc::new(
            move |r| match (r["params"][2].as_str(), r["params"][1].as_str()) {
                (Some("login"), _) => login_ok(json!({})),
                (Some("status"), Some("network.wireless")) => result(json!([0, {
                    "radio0": {"interfaces": [{"ifname": "a0", "config": {"mode": "ap"}}]},
                    "radio1": {"interfaces": [{"ifname": "b0", "config": {"mode": "ap"}}]},
                }])),
                (Some("board"), _) => result(json!([6])),
                (Some("scan"), _) if refused.load(Ordering::SeqCst) => result(json!([6])),
                _ => result(json!([0])),
            },
        ),
    );
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("config.toml");
    let text = format!(
        "site = \"home\"\ndata_dir = \"{}\"\n[[device]]\nname = \"ap\"\nurl = \"{}\"\n\
         role = \"ap\"\nallow_http = true\n",
        home.path().join("data").display(),
        mock.url
    );
    std::fs::write(&config, text).unwrap();
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
    let collect = |flags: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_wrtscope"))
            .env_clear()
            .env("HOME", home.path())
            .env("WRTSCOPE_CONFIG", &config)
            .env("WRTSCOPE_PASSWORD", PASSWORD)
            .args(["collect", "--snapshot"])
            .args(flags)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8_lossy(&out.stderr).into_owned()
    };

    let quiet = collect(&[]);
    assert_eq!(mock.seen.count("scan"), 0);
    assert!(!quiet.contains("scan"), "{quiet}");

    // Another refused call, and a scan that is permitted: no warning.
    let permitted = collect(&["--neighbors"]);
    assert_eq!(mock.seen.count("scan"), 2);
    assert!(!permitted.contains("scan"), "{permitted}");

    refuse.store(true, Ordering::SeqCst);
    let warned = collect(&["--neighbors"]);
    assert_eq!(mock.seen.count("scan"), 4);
    assert_eq!(warned.matches("a scan was refused").count(), 1, "{warned}");
    assert!(
        warned.contains("`wrtscope config acl --neighbors`"),
        "{warned}"
    );
}

#[test]
fn doctor_names_what_the_login_cannot_read() {
    let doctor = |cut: fn(&mut Value)| {
        let acl = wrtscope::registry::acl(false, None);
        let read = &acl["wrtscope"]["read"];
        let mut acls = json!({"ubus": read["ubus"], "file": read["file"], "uci": {"*": ["read"]}});
        cut(&mut acls);
        let mock = serve(
            None,
            Arc::new(move |r| match r["params"][2].as_str() {
                Some("login") => login_ok(acls.clone()),
                _ => result(json!([0])),
            }),
        );
        let home = tempfile::tempdir().unwrap();
        let config = home.path().join("config.toml");
        let text = format!(
            "site = \"home\"\ndata_dir = \"{}\"\n[[device]]\nname = \"ap\"\nurl = \"{}\"\n\
             role = \"ap\"\nallow_http = true\n",
            home.path().join("data").display(),
            mock.url
        );
        std::fs::write(&config, text).unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_wrtscope"))
            .env_clear()
            .env("HOME", home.path())
            .env("WRTSCOPE_CONFIG", &config)
            .env("WRTSCOPE_PASSWORD", PASSWORD)
            .arg("doctor")
            .output()
            .unwrap();
        assert_eq!(mock.seen.count("login"), 1);
        assert_eq!(mock.seen.requests.lock().unwrap().len(), 2, "no other call");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let good = doctor(|_| ());
    assert!(
        good.contains("ok ap: login works and cannot write"),
        "{good}"
    );
    assert!(good.contains("ok ap: the login can read all"), "{good}");
    let old = doctor(|a| {
        for object in ["dawn", "poe", "mwan3", "usteer", "iwinfo"] {
            a["ubus"].as_object_mut().unwrap().remove(object);
        }
    });
    assert!(
        old.contains(
            "warn ap: the login cannot read ubus dawn get_hearing_map, ubus dawn get_network"
        ),
        "{old}"
    );
    assert!(old.contains(" and 6 more: install the ACL"), "{old}");
    let none = doctor(|a| a["ubus"] = json!({"session": ["access"]}));
    assert!(
        none.contains("ok ap: login works and cannot write"),
        "{none}"
    );
    assert!(
        none.contains("FAIL ap: the login cannot read the device"),
        "{none}"
    );
}
