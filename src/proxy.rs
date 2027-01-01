//! The L7 proxy: it learns which machine calls, opens its HTTPS with leaves of
//! the local CA, judges each request, adds the credential, and sends it on.

use std::collections::HashMap;
use std::convert::Infallible;
use std::error::Error as StdError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use chrono::Utc;
use dashmap::DashMap;
use http::header::{
    CONNECTION, CONTENT_TYPE, HOST, HeaderName, PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, TE, TRAILER,
    TRANSFER_ENCODING, UPGRADE,
};
use http::uri::{Authority as Target, PathAndQuery};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::{GaiResolver, Name};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::LazyConfigAcceptor;
use tower::Service;

use crate::audit::{AuditEvent, AuditLog, Kind, kept};
use crate::broker::Broker;
use crate::config::Authority;
use crate::freeze::FreezeController;
use crate::identity::{Registry, Resolver, Sandbox};
use crate::policy::{Action, Asked, Policy, Scheme, Verdict, normal_host};

/// What a guest is told once it is frozen.
pub const FROZEN_BODY: &str = r#"{"error":"0keys: policy violation — sandbox frozen"}"#;

type BoxError = Box<dyn StdError + Send + Sync>;
/// The body of every answer.
pub type Body = UnsyncBoxBody<Bytes, BoxError>;

/// The most connections one peer has open at once, so that one sandbox cannot
/// take the gateway from the others.
const MOST_CONNECTIONS: usize = 256;
const HANDSHAKE: Duration = Duration::from_secs(15);

/// How the proxy reaches what it forwards to. The defaults are right outside tests.
#[derive(Clone, Default)]
pub struct Upstream {
    /// Roots trusted beside the public ones.
    pub extra_roots: Vec<rustls_pki_types::CertificateDer<'static>>,
    /// Where a name is, in place of what DNS says.
    pub addresses: HashMap<String, SocketAddr>,
}

/// The gateway.
pub struct Proxy {
    pub policy: Policy,
    pub broker: Broker,
    pub authority: Authority,
    pub registry: Arc<Registry>,
    pub resolver: Resolver,
    pub audit: Arc<AuditLog>,
    pub freezer: Arc<FreezeController>,
    upstream: Upstreams,
    connections: DashMap<IpAddr, usize>,
}

/// What a gateway is put together from.
pub struct Parts {
    pub policy: Policy,
    pub broker: Broker,
    pub authority: Authority,
    pub registry: Arc<Registry>,
    pub resolver: Resolver,
    pub audit: Arc<AuditLog>,
    pub freezer: Arc<FreezeController>,
    pub upstream: Upstream,
}

/// Where a request goes, as the connection it came on has settled it.
#[derive(Clone, Debug)]
struct Destination {
    scheme: Scheme,
    host: String,
    port: u16,
}

#[derive(Clone)]
struct Caller {
    address: IpAddr,
    machine: Option<String>,
}

impl Proxy {
    /// Puts the gateway together.
    pub fn new(parts: Parts) -> anyhow::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            policy: parts.policy,
            broker: parts.broker,
            authority: parts.authority,
            registry: parts.registry,
            resolver: parts.resolver,
            audit: parts.audit,
            freezer: parts.freezer,
            upstream: Upstreams::new(parts.upstream)?,
            connections: DashMap::new(),
        }))
    }

    /// Serves until the listener is dropped.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, peer)) => {
                    let this = Arc::clone(&self);
                    tokio::spawn(async move { this.connection(stream, peer.ip().to_canonical()).await });
                }
                Err(error) => {
                    tracing::warn!(%error, "a connection could not be taken");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    async fn connection(self: Arc<Self>, stream: TcpStream, peer: IpAddr) {
        let Some(_held) = Held::take(&self, peer) else {
            tracing::warn!(%peer, "too many connections: one is dropped");
            return;
        };
        let _ = stream.set_nodelay(true);
        let machine = match self.resolver.sandbox(peer, &self.registry).await {
            Ok(found) => found.map(|one| one.registration.machine_id.clone()),
            Err(error) => {
                // Who calls is not known, so nothing is served.
                tracing::error!(%peer, "{error:#}");
                None
            }
        };
        let caller = Caller { address: peer, machine };
        let this = Arc::clone(&self);
        let service = service_fn(move |request| {
            let (this, caller) = (Arc::clone(&this), caller.clone());
            async move { Ok::<_, Infallible>(this.outer(caller, request).await) }
        });
        let served = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(60))
            .serve_connection(TokioIo::new(stream), service)
            .with_upgrades()
            .await;
        if let Err(error) = served {
            tracing::debug!(%peer, %error, "a connection ended");
        }
    }

    /// A request on the proxy's own port: a `CONNECT`, or plain HTTP in the
    /// absolute form.
    async fn outer(self: Arc<Self>, caller: Caller, mut request: Request<Incoming>) -> Response<Body> {
        if request.method() != Method::CONNECT {
            let (Some("http"), Some(authority)) = (request.uri().scheme_str(), request.uri().authority())
            else {
                return refused(
                    StatusCode::BAD_REQUEST,
                    "0keys: this is a proxy: set HTTP_PROXY and HTTPS_PROXY to it",
                );
            };
            let to = Destination {
                scheme: Scheme::Http,
                host: normal_host(authority.host()),
                port: authority.port_u16().unwrap_or(80),
            };
            return self.judged(&caller, &to, request).await;
        }

        let Some((host, port)) = request
            .uri()
            .authority()
            .and_then(|authority| Some((normal_host(authority.host()), authority.port_u16()?)))
        else {
            return refused(StatusCode::BAD_REQUEST, "0keys: CONNECT needs a host and a port");
        };
        let to = Destination { scheme: Scheme::Https, host, port };
        // A machine that may not speak is told so here. Otherwise the tunnel
        // opens whatever the policy says of the host, as only the request
        // inside tells the method and the path to judge and to log.
        let asked = Seen { method: "CONNECT", path: "" };
        if let Err(answer) = self.sandbox(&caller, &to, asked) {
            return *answer;
        }
        let this = Arc::clone(&self);
        let upgrade = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            match upgrade.await {
                Ok(upgraded) => this.tunnel(caller, to, TokioIo::new(upgraded)).await,
                Err(error) => tracing::debug!(%error, "a tunnel did not open"),
            }
        });
        Response::new(empty())
    }

    /// What is inside a `CONNECT`: TLS that this proxy ends, or nothing it lets pass.
    async fn tunnel(self: Arc<Self>, caller: Caller, to: Destination, io: TokioIo<hyper::upgrade::Upgraded>) {
        let hello = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io);
        let start = match tokio::time::timeout(HANDSHAKE, hello).await {
            Ok(Ok(start)) => start,
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => return,
            Ok(Err(_)) => {
                let verdict = self
                    .policy_of(&caller)
                    .violation("not_tls", "what went into the tunnel is not TLS, so it cannot be judged");
                self.decide(&caller, &to, Seen { method: "CONNECT", path: "" }, &verdict, None);
                return;
            }
            Err(_) => return,
        };
        let config = match self.authority.server_config(&to.host) {
            Ok(config) => config,
            Err(error) => {
                tracing::warn!(host = %to.host, "no certificate can be made: {error:#}");
                return;
            }
        };
        let stream = match tokio::time::timeout(HANDSHAKE, start.into_stream(config)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                tracing::warn!(host = %to.host, %error, "the guest did not finish TLS: does it trust the 0keys CA?");
                return;
            }
            Err(_) => return,
        };
        let service = service_fn(move |request| {
            let (this, caller, to) = (Arc::clone(&self), caller.clone(), to.clone());
            async move { Ok::<_, Infallible>(this.judged(&caller, &to, request).await) }
        });
        let mut builder = auto::Builder::new(TokioExecutor::new());
        builder.http1().timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(60));
        if let Err(error) = builder.serve_connection(TokioIo::new(stream), service).await {
            tracing::debug!(%error, "a tunnel ended");
        }
    }

    /// The sandbox that calls, when it is one that may: registered, not frozen
    /// and with an identity that still holds. Asked for every request.
    fn sandbox(
        &self,
        caller: &Caller,
        to: &Destination,
        seen: Seen<'_>,
    ) -> Result<Arc<Sandbox>, Box<Response<Body>>> {
        let found = caller.machine.as_ref().and_then(|machine| self.registry.get(machine));
        let (rule, reason) = match &found {
            Some(sandbox) if sandbox.registration.frozen => ("machine_frozen", "the sandbox is frozen"),
            Some(sandbox) if sandbox.expired() => {
                ("identity_expired", "the sandbox's identity has ended, as nothing renewed it")
            }
            Some(sandbox) => return Ok(Arc::clone(sandbox)),
            None => ("unregistered_peer", "the caller is no registered sandbox"),
        };
        let verdict = Verdict {
            action: Action::Deny,
            matched_rule: rule.to_owned(),
            inject: None,
            allow_private: false,
            reason: Some(reason.to_owned()),
        };
        self.record(caller, to, seen, &verdict, None);
        Err(Box::new(if found.is_some() {
            json(StatusCode::FORBIDDEN, FROZEN_BODY.to_owned())
        } else {
            refused(StatusCode::FORBIDDEN, "0keys: unregistered sandbox")
        }))
    }

    fn policy_of(&self, caller: &Caller) -> Policy {
        caller
            .machine
            .as_ref()
            .and_then(|machine| self.registry.get(machine))
            .and_then(|sandbox| sandbox.policy.clone())
            .unwrap_or_else(|| self.policy.clone())
    }

    /// Judges one request, and sends it on when it may go.
    async fn judged(&self, caller: &Caller, to: &Destination, request: Request<Incoming>) -> Response<Body> {
        let (mut parts, body) = request.into_parts();
        let method = parts.method.as_str().to_owned();
        let path = parts.uri.path().to_owned();
        let seen = Seen { method: &method, path: &path };
        let sandbox = match self.sandbox(caller, to, seen) {
            Ok(sandbox) => sandbox,
            Err(answer) => return *answer,
        };
        let policy = sandbox.policy.as_ref().unwrap_or(&self.policy);

        let mut verdict = if !names_only(&parts.uri, &parts.headers, to) {
            policy.violation("host_mismatch", "the request names another host than its connection")
        } else {
            policy.evaluate(Asked {
                scheme: to.scheme,
                host: &to.host,
                port: to.port,
                method: &method,
                path: &path,
            })
        };
        if verdict.action == Action::Allow {
            let why_not = if parts.headers.contains_key(UPGRADE) || method == "CONNECT" {
                Some("an upgraded connection cannot be judged")
            } else if !verdict.allow_private && to.host.parse().is_ok_and(|address| !is_public(address)) {
                Some(PrivateAddress::SAID)
            } else {
                None
            };
            if let Some(why) = why_not {
                verdict =
                    Verdict { action: Action::Deny, inject: None, reason: Some(why.to_owned()), ..verdict };
            }
        }
        if verdict.action != Action::Allow {
            return self.decide(caller, to, seen, &verdict, None).unwrap_or_else(internal);
        }

        strip_hops(&mut parts.headers);
        if let Some(name) = &verdict.inject
            && let Err(error) = self.broker.inject(name, &policy.spec().credentials, &mut parts.headers)
        {
            let denied = Verdict {
                action: Action::Deny,
                inject: None,
                reason: Some(error.to_string()),
                ..verdict.clone()
            };
            self.record(caller, to, seen, &denied, None);
            return refused(StatusCode::BAD_GATEWAY, &format!("0keys: {error}"));
        }
        let Some(uri) = forwarded(&parts.uri, to) else {
            return refused(StatusCode::BAD_REQUEST, "0keys: the request cannot be sent on");
        };
        self.record(caller, to, seen, &verdict, verdict.inject.clone());

        parts.headers.remove(HOST);
        let mut onward = Request::new(body.map_err(BoxError::from).boxed_unsync());
        *onward.method_mut() = parts.method;
        *onward.uri_mut() = uri;
        *onward.headers_mut() = parts.headers;
        match self.upstream.send(verdict.allow_private, onward).await {
            Ok(answer) => {
                let (mut parts, body) = answer.into_parts();
                strip_hops(&mut parts.headers);
                parts.version = http::Version::HTTP_11;
                parts.extensions.clear();
                Response::from_parts(parts, body.map_err(BoxError::from).boxed_unsync())
            }
            Err(error) if is_private(&error) => {
                let denied = Verdict {
                    action: Action::Deny,
                    reason: Some(PrivateAddress::SAID.to_owned()),
                    ..verdict
                };
                self.record(caller, to, seen, &denied, None);
                refused(StatusCode::FORBIDDEN, "0keys: blocked by policy")
            }
            Err(error) => {
                tracing::warn!(host = %to.host, ?error, "the upstream did not answer");
                refused(StatusCode::BAD_GATEWAY, "0keys: the upstream did not answer")
            }
        }
    }

    /// Carries out a verdict that is not an allow: records it, freezes the
    /// machine when it says so, and gives what the guest is told.
    fn decide(
        &self,
        caller: &Caller,
        to: &Destination,
        seen: Seen<'_>,
        verdict: &Verdict,
        credential: Option<String>,
    ) -> Option<Response<Body>> {
        let event = self.record(caller, to, seen, verdict, credential);
        match verdict.action {
            Action::Allow => None,
            Action::Deny => Some(refused(
                StatusCode::FORBIDDEN,
                &format!("0keys: blocked by policy (rule {})", verdict.matched_rule),
            )),
            Action::Freeze => {
                if let Some(machine) = &caller.machine {
                    self.freezer.trigger(machine, event);
                }
                Some(json(StatusCode::FORBIDDEN, FROZEN_BODY.to_owned()))
            }
        }
    }

    fn record(
        &self,
        caller: &Caller,
        to: &Destination,
        seen: Seen<'_>,
        verdict: &Verdict,
        credential: Option<String>,
    ) -> AuditEvent {
        let event = AuditEvent {
            timestamp: Utc::now(),
            machine_id: caller.machine.clone(),
            peer_ip: caller.address.to_string(),
            method: kept(seen.method),
            host: kept(&to.host),
            path: kept(seen.path),
            decision: verdict.action,
            matched_rule: verdict.matched_rule.clone(),
            credential_injected: credential,
            forensic_point_id: None,
            event: Kind::Request,
            reason: verdict.reason.clone(),
        };
        self.audit.record(&event);
        event
    }
}

/// The part of a request that goes into the audit log.
#[derive(Clone, Copy)]
struct Seen<'a> {
    method: &'a str,
    path: &'a str,
}

struct Held {
    proxy: Arc<Proxy>,
    peer: IpAddr,
}

impl Held {
    fn take(proxy: &Arc<Proxy>, peer: IpAddr) -> Option<Self> {
        let mut open = proxy.connections.entry(peer).or_insert(0);
        if *open >= MOST_CONNECTIONS {
            return None;
        }
        *open += 1;
        Some(Self { proxy: Arc::clone(proxy), peer })
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(mut open) = self.proxy.connections.get_mut(&self.peer) {
            *open = open.saturating_sub(1);
        }
        self.proxy.connections.remove_if(&self.peer, |_, open| *open == 0);
    }
}

/// Whether everything in the request that names a host names this one. A
/// request that says otherwise could be routed elsewhere than it was judged.
fn names_only(uri: &Uri, headers: &HeaderMap, to: &Destination) -> bool {
    let same = |authority: &Target| {
        normal_host(authority.host()) == to.host
            && authority.port_u16().unwrap_or(to.scheme.port()) == to.port
            && !authority.as_str().contains('@')
    };
    let mut hosts = headers.get_all(HOST).iter();
    let header = match (hosts.next(), hosts.next()) {
        (None, _) => uri.authority().is_some(),
        (Some(host), None) => Target::try_from(host.as_bytes()).is_ok_and(|host| same(&host)),
        (Some(_), Some(_)) => false,
    };
    header && uri.authority().is_none_or(same)
}

/// The request's target at the destination, never at a host the request names.
fn forwarded(from: &Uri, to: &Destination) -> Option<Uri> {
    let host = if to.host.contains(':') { format!("[{}]", to.host) } else { to.host.clone() };
    let authority = if to.port == to.scheme.port() { host } else { format!("{host}:{}", to.port) };
    Uri::builder()
        .scheme(to.scheme.as_str())
        .authority(authority)
        .path_and_query(from.path_and_query().cloned().unwrap_or(PathAndQuery::from_static("/")))
        .build()
        .ok()
}

fn strip_hops(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    let keeps_trailers = headers.get(TE).is_some_and(|te| te == "trailers");
    for name in named.into_iter().chain([
        CONNECTION,
        PROXY_AUTHENTICATE,
        PROXY_AUTHORIZATION,
        TE,
        TRAILER,
        TRANSFER_ENCODING,
        UPGRADE,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
    ]) {
        headers.remove(name);
    }
    if keeps_trailers {
        headers.insert(TE, HeaderValue::from_static("trailers"));
    }
}

fn empty() -> Body {
    Full::new(Bytes::new()).map_err(|never| match never {}).boxed_unsync()
}

pub(crate) fn json(status: StatusCode, body: String) -> Response<Body> {
    let mut answer =
        Response::new(Full::new(Bytes::from(body)).map_err(|never| match never {}).boxed_unsync());
    *answer.status_mut() = status;
    answer.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    answer
}

pub(crate) fn refused(status: StatusCode, why: &str) -> Response<Body> {
    json(status, serde_json::json!({ "error": why }).to_string())
}

fn internal() -> Response<Body> {
    refused(StatusCode::INTERNAL_SERVER_ERROR, "0keys: internal error")
}

/// Whether an address is one of the internet's. The proxy runs on the host, so
/// the others are the host itself, the cluster's nodes and its machines.
pub fn is_public(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => public_v6(v6),
    }
}

fn public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_documentation()
        || a == 0
        || a >= 240
        || (a == 100 && (64..128).contains(&b))
        || (a, b, c) == (192, 0, 0)
        || (a == 198 && (18..20).contains(&b)))
}

fn public_v6(address: Ipv6Addr) -> bool {
    let parts = address.segments();
    // Global unicast is 2000::/3. Of it, 6to4 and Teredo carry a v4 address inside.
    (parts[0] & 0xe000) == 0x2000
        && parts[0] != 0x2002
        && !(parts[0] == 0x2001 && (parts[1] == 0 || parts[1] == 0xdb8))
}

#[derive(Debug, thiserror::Error)]
#[error("{}", Self::SAID)]
struct PrivateAddress;

impl PrivateAddress {
    const SAID: &str = "the host is at a private address";
}

fn is_private(error: &hyper_util::client::legacy::Error) -> bool {
    let mut at: Option<&(dyn StdError + 'static)> = Some(error);
    while let Some(error) = at {
        if error.is::<PrivateAddress>() {
            return true;
        }
        at = error.source();
    }
    false
}

/// DNS that gives only addresses the proxy may connect to. It is what the
/// connection itself uses, so a name cannot change between check and use.
#[derive(Clone)]
struct Names {
    system: GaiResolver,
    fixed: Arc<HashMap<String, SocketAddr>>,
    private: bool,
}

impl Service<Name> for Names {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = BoxError;
    type Future = std::pin::Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.system.poll_ready(context).map_err(Into::into)
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let fixed = self.fixed.get(name.as_str()).copied();
        let asked = fixed.is_none().then(|| self.system.call(name));
        let private = self.private;
        Box::pin(async move {
            let found: Vec<SocketAddr> = match asked {
                Some(asked) => asked.await?.collect(),
                None => fixed.into_iter().collect(),
            };
            let any = !found.is_empty();
            let may: Vec<SocketAddr> = found.into_iter().filter(|at| private || is_public(at.ip())).collect();
            if any && may.is_empty() {
                return Err(PrivateAddress.into());
            }
            Ok(may.into_iter())
        })
    }
}

type Onward = Client<HttpsConnector<HttpConnector<Names>>, Body>;

struct Upstreams {
    public: Onward,
    private: Onward,
}

impl Upstreams {
    fn new(given: Upstream) -> anyhow::Result<Self> {
        let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        for root in given.extra_roots {
            roots.add(root)?;
        }
        let tls = ClientConfig::builder_with_provider(Arc::new(crate::config::crypto()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let fixed = Arc::new(given.addresses);
        let client = |private: bool| {
            let mut http = HttpConnector::new_with_resolver(Names {
                system: GaiResolver::new(),
                fixed: Arc::clone(&fixed),
                private,
            });
            http.enforce_http(false);
            http.set_nodelay(true);
            http.set_connect_timeout(Some(Duration::from_secs(10)));
            let https = hyper_rustls::HttpsConnectorBuilder::new()
                .with_tls_config(tls.clone())
                .https_or_http()
                .enable_http1()
                .enable_http2()
                .wrap_connector(http);
            Client::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(60))
                .pool_timer(TokioTimer::new())
                .build(https)
        };
        Ok(Self { public: client(false), private: client(true) })
    }

    async fn send(
        &self,
        private: bool,
        request: Request<Body>,
    ) -> Result<Response<Incoming>, hyper_util::client::legacy::Error> {
        if private { &self.private } else { &self.public }.request(request).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_internets_addresses_are_public() {
        for private in [
            "10.255.255.251",
            "127.0.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "172.20.0.1",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::",
            "2001:0:1::",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private}");
        }
        for public in ["1.1.1.1", "140.82.112.5", "2606:4700:4700::1111", "::ffff:1.1.1.1"] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
    }

    #[test]
    fn a_request_must_name_its_connections_host_and_no_other() {
        let to = Destination { scheme: Scheme::Https, host: "api.github.com".to_owned(), port: 443 };
        let names = |uri: &str, hosts: &[&str]| {
            let mut headers = HeaderMap::new();
            for host in hosts {
                headers.append(HOST, HeaderValue::from_str(host).unwrap());
            }
            names_only(&uri.parse().unwrap(), &headers, &to)
        };
        assert!(names("/user", &["api.github.com"]));
        assert!(names("/user", &["API.github.com:443"]));
        assert!(names("https://api.github.com/user", &[]));
        assert!(!names("/user", &[]));
        assert!(!names("/user", &["evil.test"]));
        assert!(!names("/user", &["api.github.com:8443"]));
        assert!(!names("/user", &["api.github.com", "evil.test"]));
        assert!(!names("https://evil.test/user", &["api.github.com"]));
    }
}
