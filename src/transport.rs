//! The only module that opens a connection. JSON-RPC to `<url>/ubus` over HTTPS.

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use ureq::Agent;
use ureq::config::Config;
use ureq::tls::{RootCerts, TlsConfig};
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, TcpConnector, Transport,
    TransportAdapter,
};

use crate::action::WriteCall;
use crate::apply::{WriteError, Writer};
use crate::record::{FetchOutcome, FetchRecord};
use crate::registry::{self, Source};
use crate::types::now_unix_millis;

pub const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

const NO_SESSION: &str = "00000000000000000000000000000000";
const SESSION_SECONDS: u32 = 300;
const DROP_TIMEOUT: Duration = Duration::from_secs(2);
/// A scan takes some seconds, so a shorter limit is not applied to it.
const SCAN_TIMEOUT: Duration = Duration::from_secs(30);
/// ubus status of a call with an argument that the object does not know.
const INVALID_ARGUMENT: i64 = 2;
const NO_FALLBACK: &str = "this release refuses the call over HTTPS, and \
     luci-rpc.getWirelessDevices is not permitted or not there: install the new ACL of `wrtscope \
     config acl` and the package rpcd-mod-luci";
/// Five pings without a reply take some seconds.
const PING_TIMEOUT: Duration = Duration::from_secs(20);
/// The pause before a read is sent again after the connection broke.
const AGAIN: Duration = Duration::from_millis(500);
const PIN_MISMATCH: &str = "pin mismatch, device certificate SHA-256 is ";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsPolicy {
    /// Certificate chain and host name are checked against the OS trust store.
    Verify,
    /// SHA-256 of the DER leaf certificate must match. Handshake signatures are still checked.
    Pin([u8; 32]),
    /// No certificate check. Explicit opt-out.
    Insecure,
}

#[derive(Clone)]
pub struct DeviceAccess {
    /// Validated by `parse_base_url`.
    pub url: http::Uri,
    pub username: String,
    pub password: String,
    pub tls: TlsPolicy,
    /// Limit for each request.
    pub timeout: Duration,
}

impl fmt::Debug for DeviceAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAccess")
            .field("url", &self.url)
            .field("username", &self.username)
            .field("password", &"<hidden>")
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ConnectError {
    #[error(
        "login refused: wrong user name or password, or /etc/config/rpcd on the device has no \
         `config login` for this user"
    )]
    LoginRefused,
    #[error("certificate not accepted: {0}")]
    Certificate(String),
    /// Text is written by wrtscope and never quotes a reply body or the password.
    #[error("cannot connect: {0}")]
    Unreachable(String),
}

/// Accepts `https://host[:port][/]`. `http` only with `allow_http`. Refuses user info, a
/// path, a query and a fragment. Error text never repeats user info.
pub fn parse_base_url(raw: &str, allow_http: bool) -> Result<http::Uri, String> {
    // Checked on the raw text: `http::Uri` silently drops a fragment.
    if raw.contains('@') {
        return Err("URL must not contain a user name or password".into());
    }
    if raw.contains(['?', '#']) {
        return Err("URL must not contain a query or a fragment".into());
    }
    let uri: http::Uri = raw.parse().map_err(|_| "URL is not valid".to_string())?;
    let scheme = match uri.scheme_str() {
        Some("https") => "https",
        Some("http") if allow_http => "http",
        Some("http") => return Err("URL must use https".into()),
        _ => return Err("URL must start with https://".into()),
    };
    if !matches!(uri.path(), "" | "/") {
        return Err("URL must not contain a path".into());
    }
    let authority = uri.authority().ok_or("URL has no host")?;
    let host = authority.host();
    let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => v6.parse::<Ipv6Addr>().is_ok(),
        None => {
            !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        }
    };
    if !host_ok {
        return Err("URL host is not valid".into());
    }
    let port_ok = match authority.as_str().strip_prefix(host) {
        Some("") => true,
        Some(rest) => rest.strip_prefix(':').is_some_and(|p| {
            p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|p| p > 0)
        }),
        None => false,
    };
    if !port_ok {
        return Err("URL port is not valid".into());
    }
    http::Uri::builder()
        .scheme(scheme)
        .authority(authority.clone())
        .path_and_query("/")
        .build()
        .map_err(|_| "URL is not valid".into())
}

/// One reply. `body` is `Some` only when `record.outcome` is `Ok`.
#[derive(Debug, Clone)]
pub struct Fetched {
    pub record: FetchRecord,
    pub body: Option<Value>,
}

/// Lets tests replace the network.
pub trait Fetcher {
    fn fetch(&self, source: &Source) -> Fetched;

    fn wait(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

impl<F: Fetcher> Fetcher for Arc<F> {
    fn fetch(&self, source: &Source) -> Fetched {
        F::fetch(self, source)
    }

    fn wait(&self, time: Duration) {
        F::wait(self, time);
    }
}

/// A logged-in ubus session. `Drop` makes a best effort to call `session.destroy`.
pub struct Session {
    client: Client,
    /// `None` once the session is destroyed.
    sid: Option<String>,
    write_grants: Vec<String>,
    acls: Value,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("endpoint", &self.client.endpoint)
            .finish_non_exhaustive()
    }
}

impl Session {
    pub fn connect(access: &DeviceAccess) -> Result<Self, ConnectError> {
        let client = Client::new(access)?;
        let args = json!({
            "username": access.username,
            "password": access.password,
            "timeout": SESSION_SECONDS,
        });
        let reply = client
            .read(NO_SESSION, "session", "login", &args, client.timeout)
            .map_err(|e| match e {
                CallError::Certificate(why) => ConnectError::Certificate(why),
                CallError::Broken(why) | CallError::Other(why) => ConnectError::Unreachable(why),
            })?;
        let data = match reply {
            Reply::Data(data) => data,
            Reply::Status(6) => return Err(ConnectError::LoginRefused),
            Reply::Status(code) => {
                return Err(ConnectError::Unreachable(format!(
                    "login failed with ubus status {code}"
                )));
            }
            Reply::RpcError(code) => {
                return Err(ConnectError::Unreachable(format!(
                    "login failed with JSON-RPC error {code}"
                )));
            }
        };
        let sid = data
            .get("ubus_rpc_session")
            .and_then(Value::as_str)
            .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| {
                ConnectError::Unreachable("login reply has no valid session id".into())
            })?;
        Ok(Self {
            sid: Some(sid.to_string()),
            write_grants: find_write_grants(data.get("acls")),
            acls: data.get("acls").cloned().unwrap_or_default(),
            client,
        })
    }

    /// Write grants of this session, as `scope object function`, from the `acls` in the login
    /// reply. Empty means the login can only read. Anything not understood counts as a write.
    #[must_use]
    pub fn write_grants(&self) -> Vec<String> {
        self.write_grants.clone()
    }

    /// What `collect` reads and this session may not, as `scope object function`. An ACL file from
    /// an older version, or one that `rpcd` did not load, has gaps. Needs no call.
    #[must_use]
    pub fn missing_reads(&self, ping: Option<registry::Target>) -> Vec<String> {
        find_missing_reads(&self.acls, &registry::acl(false, ping))
    }

    /// Destroys the session on the device.
    pub fn close(mut self) {
        self.destroy(self.client.timeout);
    }

    fn destroy(&mut self, timeout: Duration) {
        if let Some(sid) = self.sid.take() {
            // Best effort: the session also expires on the device.
            let _ = self
                .client
                .call(&sid, "session", "destroy", &json!({}), timeout);
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.destroy(self.client.timeout.min(DROP_TIMEOUT));
    }
}

fn request_timeout(source: &Source, configured: Duration) -> Duration {
    match source {
        Source::IwinfoScan(_) => configured.max(SCAN_TIMEOUT),
        Source::Ping(_) => configured.max(PING_TIMEOUT),
        _ => configured,
    }
}

impl Fetcher for Session {
    fn fetch(&self, source: &Source) -> Fetched {
        let sent_ms = now_unix_millis();
        let started = Instant::now();
        let call = source.call();
        let sid = self.sid.as_deref().unwrap_or(NO_SESSION);
        let timeout = request_timeout(source, self.client.timeout);
        let (object, client) = (&call.object, &self.client);
        let reply = match source {
            // Each one disturbs a radio or sends packets, so it is never sent twice.
            Source::IwinfoScan(_) | Source::Ping(_) => {
                client.call(sid, object, call.method, &call.args, timeout)
            }
            _ => client.read(sid, object, call.method, &call.args, timeout),
        };
        let (reply, second) = match (reply, source.fallback()) {
            (Ok(Reply::Status(INVALID_ARGUMENT)), Some(call)) => {
                let reply = client.read(sid, &call.object, call.method, &call.args, timeout);
                (reply, Some(call))
            }
            (reply, _) => (reply, None),
        };
        let (outcome, body) = match reply {
            Ok(Reply::Data(data)) => (FetchOutcome::Ok, Some(data)),
            // The device has the data, so this is not `Absent`.
            Ok(Reply::Status(3..=6) | Reply::RpcError(-32000 | -32002)) if second.is_some() => {
                failed(NO_FALLBACK.into())
            }
            Ok(Reply::Status(3..=5) | Reply::RpcError(-32000)) => (FetchOutcome::Absent, None),
            Ok(Reply::Status(6) | Reply::RpcError(-32002)) => (FetchOutcome::Denied, None),
            Ok(Reply::Status(7)) => failed("ubus timeout".into()),
            Ok(Reply::Status(code)) => failed(format!("ubus status {code}")),
            Ok(Reply::RpcError(code)) => failed(format!("JSON-RPC error {code}")),
            Err(CallError::Certificate(why)) => failed(format!("certificate not accepted: {why}")),
            Err(CallError::Broken(why) | CallError::Other(why)) => failed(why),
        };
        Fetched {
            record: FetchRecord {
                source: source.name(),
                outcome,
                sent_ms,
                elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            },
            body,
        }
    }
}

/// A session of the write login. Only `cli::apply` may use it.
pub struct WriteSession(Session);

impl WriteSession {
    pub fn connect(access: &DeviceAccess) -> Result<Self, ConnectError> {
        Session::connect(access).map(Self)
    }

    pub fn close(self) {
        self.0.close();
    }
}

impl Fetcher for WriteSession {
    fn fetch(&self, source: &Source) -> Fetched {
        self.0.fetch(source)
    }
}

impl Writer for WriteSession {
    fn write(&self, call: &WriteCall) -> Result<(), WriteError> {
        let session = &self.0;
        let call = call.call();
        let sid = session.sid.as_deref().unwrap_or(NO_SESSION);
        let client = &session.client;
        match client.call(sid, &call.object, call.method, &call.args, client.timeout) {
            Ok(Reply::Data(_)) => Ok(()),
            Ok(Reply::Status(5)) => Err(WriteError::NoData),
            Ok(Reply::Status(6) | Reply::RpcError(-32002)) => Err(WriteError::Refused),
            Ok(Reply::Status(code)) => Err(WriteError::Failed(format!("ubus status {code}"))),
            Ok(Reply::RpcError(code)) => Err(WriteError::Failed(format!("JSON-RPC error {code}"))),
            Err(CallError::Certificate(why) | CallError::Broken(why) | CallError::Other(why)) => {
                Err(WriteError::Failed(why))
            }
        }
    }
}

fn failed(reason: String) -> (FetchOutcome, Option<Value>) {
    (FetchOutcome::Failed { reason }, None)
}

/// A reply that follows the protocol.
enum Reply {
    Data(Value),
    /// ubus status other than 0.
    Status(i64),
    RpcError(i64),
}

/// Why there is no such reply. The text is ours and never quotes the device.
enum CallError {
    Certificate(String),
    /// The connection broke or was not made. Not a timeout.
    Broken(String),
    Other(String),
}

struct Client {
    agent: Agent,
    endpoint: String,
    timeout: Duration,
    next_id: AtomicU64,
}

impl Client {
    fn new(access: &DeviceAccess) -> Result<Self, ConnectError> {
        let unreachable = |why: &str| ConnectError::Unreachable(why.into());
        let (Some(scheme), Some(authority)) = (access.url.scheme_str(), access.url.authority())
        else {
            return Err(unreachable("URL is not complete"));
        };
        let https = scheme == "https";
        let provider = Arc::new(aws_lc_rs::default_provider());
        let tls = TlsConfig::builder()
            .unversioned_rustls_crypto_provider(provider.clone())
            .root_certs(RootCerts::PlatformVerifier)
            .disable_verification(access.tls == TlsPolicy::Insecure)
            .build();
        let config = Config::builder()
            .https_only(https)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .proxy(None)
            .timeout_global(Some(access.timeout))
            .tls_config(tls)
            .build();
        let agent = match access.tls {
            TlsPolicy::Pin(_) if !https => {
                return Err(unreachable("a pinned certificate needs https"));
            }
            TlsPolicy::Pin(pin) => Agent::with_parts(
                config,
                ().chain(TcpConnector::default())
                    .chain(PinConnector::new(pin, provider)?),
                DefaultResolver::default(),
            ),
            TlsPolicy::Verify | TlsPolicy::Insecure => config.new_agent(),
        };
        Ok(Self {
            agent,
            endpoint: format!("{scheme}://{authority}/ubus"),
            timeout: access.timeout,
            next_id: AtomicU64::new(1),
        })
    }

    /// A request that changes nothing. It is sent once more when the connection breaks, as on
    /// a link that moves. After a timeout it is not: that would double the wait for a dead device.
    fn read(
        &self,
        sid: &str,
        object: &str,
        method: &str,
        args: &Value,
        timeout: Duration,
    ) -> Result<Reply, CallError> {
        match self.call(sid, object, method, args, timeout) {
            Err(CallError::Broken(_)) => {
                std::thread::sleep(AGAIN);
                self.call(sid, object, method, args, timeout)
            }
            reply => reply,
        }
    }

    /// One request, no retry.
    fn call(
        &self,
        sid: &str,
        object: &str,
        method: &str,
        args: &Value,
        timeout: Duration,
    ) -> Result<Reply, CallError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "call",
            "params": [sid, object, method, args],
        })
        .to_string();
        let mut response = self
            .agent
            .post(&self.endpoint)
            .config()
            .timeout_global(Some(timeout))
            .build()
            .header("content-type", "application/json")
            .send(request.as_str())
            .map_err(|e| describe(&e))?;

        let status = response.status().as_u16();
        if status != 200 {
            return Err(CallError::Other(format!("HTTP status {status}")));
        }
        let too_large = || CallError::Other("reply is too large".into());
        if response
            .body()
            .content_length()
            .is_some_and(|n| n > MAX_RESPONSE_BYTES)
        {
            return Err(too_large());
        }
        let bytes = response
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE_BYTES)
            .read_to_vec()
            .map_err(|e| match e {
                ureq::Error::BodyExceedsLimit(_) => too_large(),
                e => describe(&e),
            })?;
        parse_reply(&bytes, id).map_err(|why| CallError::Other(why.into()))
    }
}

fn parse_reply(bytes: &[u8], id: u64) -> Result<Reply, &'static str> {
    let mut reply: Value = serde_json::from_slice(bytes).map_err(|_| "reply is not valid JSON")?;
    if reply.get("id").and_then(Value::as_u64) != Some(id) {
        return Err("reply has the wrong id");
    }
    if let Some(error) = reply.get("error") {
        let code = error.get("code").and_then(Value::as_i64);
        return code.map(Reply::RpcError).ok_or("reply has a bad error");
    }
    let Some(Value::Array(result)) = reply.get_mut("result").map(Value::take) else {
        return Err("reply has no result");
    };
    let mut result = result.into_iter();
    match result.next().and_then(|c| c.as_i64()) {
        Some(0) => match result.next() {
            None => Ok(Reply::Data(Value::Object(Map::new()))),
            Some(data @ Value::Object(_)) => Ok(Reply::Data(data)),
            Some(_) => Err("reply data is not an object"),
        },
        Some(code) => Ok(Reply::Status(code)),
        None => Err("reply has no status code"),
    }
}

/// Turns an HTTP client error into text of our own.
fn describe(error: &ureq::Error) -> CallError {
    let tls = match error {
        ureq::Error::Rustls(e) => Some(e),
        ureq::Error::Io(e) => e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()),
        _ => None,
    };
    if let Some(tls) = tls {
        return match tls {
            rustls::Error::General(text) if text.starts_with(PIN_MISMATCH) => {
                CallError::Certificate(text.clone())
            }
            rustls::Error::InvalidCertificate(why) => CallError::Certificate(
                match why {
                    rustls::CertificateError::UnknownIssuer => "issuer is not trusted",
                    rustls::CertificateError::Expired
                    | rustls::CertificateError::ExpiredContext { .. } => "certificate has expired",
                    rustls::CertificateError::NotValidForName
                    | rustls::CertificateError::NotValidForNameContext { .. } => {
                        "certificate is for another host name"
                    }
                    rustls::CertificateError::BadSignature => "bad signature",
                    _ => "certificate check failed",
                }
                .into(),
            ),
            _ => CallError::Other("TLS error".into()),
        };
    }
    match error {
        ureq::Error::Timeout(_) => CallError::Other("timed out".into()),
        ureq::Error::HostNotFound => CallError::Other("host not found".into()),
        ureq::Error::Io(e) if e.kind() == io::ErrorKind::TimedOut => {
            CallError::Other("timed out".into())
        }
        ureq::Error::Io(e) => CallError::Broken(format!("network error: {}", e.kind())),
        ureq::Error::ConnectionFailed => CallError::Broken("connection failed".into()),
        _ => CallError::Other("HTTP protocol error".into()),
    }
}

/// Functions a read-only login may hold, as `(object, function)`.
fn read_allow_list() -> BTreeSet<(String, String)> {
    let mut allowed: BTreeSet<(String, String)> = ["access", "destroy", "login", "get", "list"]
        .map(|f| ("session".into(), f.into()))
        .into();
    let acl = registry::acl(true, None);
    for (object, methods) in acl["wrtscope"]["read"]["ubus"]
        .as_object()
        .into_iter()
        .flatten()
    {
        for method in methods.as_array().into_iter().flatten() {
            if let Some(method) = method.as_str() {
                allowed.insert((object.clone(), method.into()));
            }
        }
    }
    allowed
}

fn is_read(
    allowed: &BTreeSet<(String, String)>,
    scope: &str,
    object: &str,
    function: &str,
) -> bool {
    let wildcard = |s: &str| s.contains(['*', '?', '[']);
    match scope {
        "ubus" => match object.strip_prefix("hostapd.") {
            Some(ifname) if ifname == "*" || !wildcard(ifname) => function.starts_with("get_"),
            _ => {
                !wildcard(object)
                    && !wildcard(function)
                    && allowed.contains(&(object.into(), function.into()))
            }
        },
        "uci" | "access-group" => function == "read",
        "file" => function == "read" || function == "list",
        "cgi-io" => object == "download" && function == "read",
        _ => false,
    }
}

/// The login may execute the ping command of at least one target.
fn may_ping(scopes: &Map<String, Value>) -> bool {
    let files = scopes.get("file").and_then(Value::as_object);
    files.into_iter().flatten().any(|(object, functions)| {
        registry::is_ping_command(object)
            && functions
                .as_array()
                .is_some_and(|list| list.iter().any(|f| f == "exec"))
    })
}

/// Fails closed: whatever is not understood is reported as a write.
fn find_write_grants(acls: Option<&Value>) -> Vec<String> {
    let Some(scopes) = acls.and_then(Value::as_object) else {
        return vec!["acls * unreadable".into()];
    };
    let allowed = read_allow_list();
    let may_ping = may_ping(scopes);
    let mut writes = BTreeSet::new();
    for (scope, objects) in scopes {
        let Some(objects) = objects.as_object() else {
            writes.insert(format!("{scope} * unreadable"));
            continue;
        };
        for (object, functions) in objects {
            let Some(functions) = functions.as_array() else {
                writes.insert(format!("{scope} {object} unreadable"));
                continue;
            };
            for function in functions {
                let Some(function) = function.as_str() else {
                    writes.insert(format!("{scope} {object} unreadable"));
                    continue;
                };
                // The only commands that a read-only login may execute. `file exec` alone
                // does not say which ones, so it needs the command in the scope `file`.
                let ping = function == "exec"
                    && match scope.as_str() {
                        "ubus" => object == "file" && may_ping,
                        "file" => registry::is_ping_command(object),
                        _ => false,
                    };
                if !ping && !is_read(&allowed, scope, object, function) {
                    writes.insert(format!("{scope} {object} {function}"));
                }
            }
        }
    }
    writes.into_iter().collect()
}

/// As `fnmatch` in rpcd, where `*` also matches `/`. Here, `?` and `[` match only themselves.
fn matches(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let mut last = None;
    for part in parts {
        if let Some(middle) = last.replace(part) {
            let Some(at) = rest.find(middle) else {
                return false;
            };
            rest = &rest[at + middle.len()..];
        }
    }
    last.map_or(rest.is_empty(), |end| rest.ends_with(end))
}

fn find_missing_reads(acls: &Value, wanted: &Value) -> Vec<String> {
    let granted = |scope: &str, object: &str, function: &str| {
        let objects = acls.get(scope).and_then(Value::as_object);
        objects.into_iter().flatten().any(|(pattern, functions)| {
            matches(pattern, object)
                && functions
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|f| f.as_str().is_some_and(|f| matches(f, function)))
        })
    };
    let read = &wanted["wrtscope"]["read"];
    let mut missing = Vec::new();
    let mut want = |scope: &str, object: &str, function: &str| {
        if !granted(scope, object, function) {
            missing.push(format!("{scope} {object} {function}"));
        }
    };
    for scope in ["ubus", "file"] {
        for (object, functions) in read[scope].as_object().into_iter().flatten() {
            for function in functions.as_array().into_iter().flatten() {
                want(scope, object, function.as_str().unwrap_or_default());
            }
        }
    }
    for package in read["uci"].as_array().into_iter().flatten() {
        want("uci", package.as_str().unwrap_or_default(), "read");
    }
    missing
}

/// Accepts exactly one certificate. Name, chain and expiry are not looked at.
#[derive(Debug)]
struct PinVerifier {
    pin: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = Sha256::digest(end_entity.as_ref());
        let difference = actual.iter().zip(self.pin).fold(0, |d, (a, b)| d | (a ^ b));
        if difference == 0 {
            Ok(ServerCertVerified::assertion())
        } else {
            let hex: String = actual.iter().map(|b| format!("{b:02x}")).collect();
            Err(rustls::Error::General(format!("{PIN_MISMATCH}{hex}")))
        }
    }

    // The certificate is public. These checks prove that the peer holds its private key.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// ureq's rustls connector with our own verifier, which its `TlsConfig` cannot take.
#[derive(Debug)]
struct PinConnector {
    config: Arc<ClientConfig>,
}

impl PinConnector {
    fn new(pin: [u8; 32], provider: Arc<CryptoProvider>) -> Result<Self, ConnectError> {
        let verifier = Arc::new(PinVerifier {
            pin,
            provider: provider.clone(),
        });
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| ConnectError::Unreachable("TLS setup failed".into()))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        Ok(Self {
            config: Arc::new(config),
        })
    }
}

impl<In: Transport> Connector<In> for PinConnector {
    type Out = PinTransport;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        // Never hand on a connection without TLS.
        let Some(transport) = chained else {
            return Err(ureq::Error::ConnectionFailed);
        };
        let name = details
            .uri
            .host()
            .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string())
            .and_then(|h| ServerName::try_from(h).ok())
            .ok_or(ureq::Error::Tls("invalid server name"))?;
        let mut conn = ClientConnection::new(self.config.clone(), name)?;
        let mut sock = TransportAdapter::new(transport.boxed(), details.current_time.clone());
        sock.set_timeout(details.timeout);
        conn.complete_io(&mut sock)?;
        Ok(Some(PinTransport {
            buffers: LazyBuffers::new(
                details.config.input_buffer_size(),
                details.config.output_buffer_size(),
            ),
            stream: StreamOwned { conn, sock },
        }))
    }
}

struct PinTransport {
    buffers: LazyBuffers,
    stream: StreamOwned<ClientConnection, TransportAdapter>,
}

impl fmt::Debug for PinTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinTransport").finish_non_exhaustive()
    }
}

impl Transport for PinTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.sock.set_timeout(timeout);
        io::Write::write_all(&mut self.stream, &self.buffers.output()[..amount])?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.sock.set_timeout(timeout);
        let input = self.buffers.input_append_buf();
        let amount = io::Read::read(&mut self.stream, input)?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.sock.get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::IfName;

    #[test]
    fn a_scan_gets_a_longer_limit() {
        let ifname = IfName::parse("phy0-ap0").ok();
        let (Some(scan), info) = (
            ifname.clone().map(Source::IwinfoScan),
            ifname.map(Source::IwinfoInfo),
        ) else {
            panic!("valid name");
        };
        let seconds = Duration::from_secs;
        assert_eq!(request_timeout(&scan, seconds(10)), seconds(30));
        assert_eq!(request_timeout(&scan, seconds(120)), seconds(120));
        assert!(info.is_some_and(|i| request_timeout(&i, seconds(10)) == seconds(10)));
    }

    #[test]
    fn a_ping_gets_a_longer_limit() {
        let ping = Source::Ping("192.0.2.1".parse().expect("target"));
        let seconds = Duration::from_secs;
        assert_eq!(request_timeout(&ping, seconds(10)), seconds(20));
        assert_eq!(request_timeout(&ping, seconds(120)), seconds(120));
    }
}
