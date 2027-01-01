//! The proxy's own API, for the `zerokeys` CLI: registering sandboxes and
//! following the audit log. It wants a token, and it never answers a machine:
//! guests reach every port of a host service, this one too.

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use bytes::Bytes;
use futures_util::{Stream, StreamExt, stream};
use http::header::AUTHORIZATION;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use tokio::sync::broadcast::error::RecvError;

use serde::{Deserialize, Serialize};

use crate::audit::AuditEvent;
use crate::broker::Secret;
use crate::identity::{RegisterError, Registration};
use crate::proxy::{Body, Proxy, json, refused};

const MOST_BODY: usize = 1 << 20;

/// Serves the admin API until the listener is dropped.
pub async fn serve(proxy: Arc<Proxy>, token: Secret, listener: TcpListener) {
    let token = Arc::new(token);
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let (proxy, token) = (Arc::clone(&proxy), Arc::clone(&token));
        tokio::spawn(async move {
            let peer = peer.ip().to_canonical();
            let service = service_fn(move |request| {
                let (proxy, token) = (Arc::clone(&proxy), Arc::clone(&token));
                async move { Ok::<_, Infallible>(answer(&proxy, &token, peer, request).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

/// Compares without saying, by how long it takes, how much was right.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |differs, (a, b)| differs | (a ^ b)) == 0
}

async fn answer(proxy: &Proxy, token: &Secret, peer: IpAddr, request: Request<Incoming>) -> Response<Body> {
    match proxy.resolver.machine_at(peer).await {
        Ok(None) => {}
        Ok(Some(machine)) => {
            tracing::warn!(machine, "a machine called the admin API and was refused");
            return refused(StatusCode::FORBIDDEN, "0keys: machines cannot use this");
        }
        Err(error) => {
            tracing::error!("{error:#}");
            return refused(StatusCode::SERVICE_UNAVAILABLE, "0keys: the worker does not answer");
        }
    }
    let proven = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
        .is_some_and(|given| same(given, token.expose().as_bytes()));
    if !proven {
        return refused(StatusCode::UNAUTHORIZED, "0keys: a token is needed");
    }

    let path = request.uri().path().to_owned();
    match (request.method(), path.as_str()) {
        (&Method::POST, "/v1/machines") => register(proxy, request).await,
        (&Method::DELETE, _) if path.starts_with("/v1/machines/") => {
            let machine = path.trim_start_matches("/v1/machines/");
            if proxy.registry.remove(machine) {
                no_content()
            } else {
                refused(StatusCode::NOT_FOUND, "0keys: no such sandbox")
            }
        }
        (&Method::PUT, _) if path.starts_with("/v1/leases/") => {
            if proxy.registry.renew(path.trim_start_matches("/v1/leases/")) {
                lease(proxy)
            } else {
                refused(StatusCode::CONFLICT, "0keys: this sandbox has no identity to renew")
            }
        }
        (&Method::GET, "/v1/audit") => audit(proxy, request.uri().query().unwrap_or_default()),
        _ => refused(StatusCode::NOT_FOUND, "0keys: no such call"),
    }
}

/// How long the identity now holds, so that the caller knows when to renew it.
#[derive(Serialize, Deserialize)]
struct Lease {
    lease_ms: u64,
}

fn lease(proxy: &Proxy) -> Response<Body> {
    let lease = Lease { lease_ms: u64::try_from(proxy.registry.lease.as_millis()).unwrap_or(u64::MAX) };
    json(StatusCode::OK, serde_json::to_string(&lease).unwrap_or_default())
}

fn no_content() -> Response<Body> {
    let mut answer = Response::new(Full::new(Bytes::new()).map_err(|never| match never {}).boxed_unsync());
    *answer.status_mut() = StatusCode::NO_CONTENT;
    answer
}

async fn register(proxy: &Proxy, request: Request<Incoming>) -> Response<Body> {
    let Ok(body) = Limited::new(request.into_body(), MOST_BODY).collect().await else {
        return refused(StatusCode::PAYLOAD_TOO_LARGE, "0keys: the body is too large");
    };
    let registration: Registration = match serde_json::from_slice(&body.to_bytes()) {
        Ok(registration) => registration,
        Err(error) => return refused(StatusCode::BAD_REQUEST, &format!("0keys: {error}")),
    };
    // The worker's word on which machine has the address goes before the caller's.
    if let crate::identity::Resolver::Worker(_) = proxy.resolver {
        match proxy.resolver.machine_at(registration.peer_ip).await {
            Ok(Some(machine)) if machine == registration.machine_id => {}
            Ok(_) => {
                return refused(
                    StatusCode::CONFLICT,
                    "0keys: that machine does not have that address on this worker",
                );
            }
            Err(error) => return refused(StatusCode::SERVICE_UNAVAILABLE, &format!("0keys: {error:#}")),
        }
    }
    match proxy.registry.register(registration) {
        Ok(()) => lease(proxy),
        Err(error @ RegisterError::Policy(_)) => refused(StatusCode::BAD_REQUEST, &format!("0keys: {error}")),
        Err(error @ RegisterError::Unkept(_)) => {
            refused(StatusCode::INTERNAL_SERVER_ERROR, &format!("0keys: {error}"))
        }
        Err(error) => refused(StatusCode::CONFLICT, &format!("0keys: {error}")),
    }
}

fn audit(proxy: &Proxy, query: &str) -> Response<Body> {
    let asked = |name: &str| {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
            .filter(|value| !value.is_empty())
    };
    let machine = asked("machine").map(str::to_owned);
    let (so_far, live) = match proxy.audit.follow() {
        Ok(followed) => followed,
        Err(error) => return refused(StatusCode::INTERNAL_SERVER_ERROR, &format!("0keys: {error:#}")),
    };
    let live = asked("follow").is_some().then_some(live);
    let from_now = stream::unfold(live, |live| async move {
        let mut live = live?;
        loop {
            match live.recv().await {
                Ok(event) => return Some((event, Some(live))),
                Err(RecvError::Lagged(missed)) => tracing::warn!(missed, "a follower fell behind"),
                Err(RecvError::Closed) => return None,
            }
        }
    });
    let events = stream::iter(so_far)
        .chain(from_now)
        .filter(move |event| {
            let wanted = machine.is_none() || event.machine_id == machine;
            std::future::ready(wanted)
        })
        .filter_map(|event| async move {
            let mut line = serde_json::to_vec(&event).ok()?;
            line.push(b'\n');
            Some(Ok(Frame::data(Bytes::from(line))))
        });
    Response::new(StreamBody::new(events).boxed_unsync())
}

/// The CLI's side of the API.
#[derive(Clone)]
pub struct Admin {
    at: String,
    token: Secret,
    client: Client<hyper_util::client::legacy::connect::HttpConnector, Full<Bytes>>,
}

impl Admin {
    /// Speaks to the API at this URL, with this token.
    pub fn new(at: String, token: String) -> Self {
        let mut http = hyper_util::client::legacy::connect::HttpConnector::new();
        http.set_connect_timeout(Some(Duration::from_secs(5)));
        Self {
            at: at.trim_end_matches('/').to_owned(),
            token: Secret::new(token),
            client: Client::builder(TokioExecutor::new()).build(http),
        }
    }

    async fn call(&self, method: Method, path: &str, body: Vec<u8>) -> anyhow::Result<Response<Incoming>> {
        let request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.at))
            .header(AUTHORIZATION, format!("Bearer {}", self.token.expose()))
            .body(Full::new(Bytes::from(body)))?;
        let answer = self.client.request(request).await.with_context(|| {
            format!("the 0keys proxy does not answer at {}: is its host service running?", self.at)
        })?;
        if answer.status().is_success() {
            return Ok(answer);
        }
        let status = answer.status();
        let said = answer.into_body().collect().await?.to_bytes();
        bail!("the 0keys proxy answered {status}: {}", String::from_utf8_lossy(&said));
    }

    /// Gives the sandbox its identity, and says how long it holds.
    pub async fn register(&self, registration: &Registration) -> anyhow::Result<Duration> {
        let answer = self.call(Method::POST, "/v1/machines", serde_json::to_vec(registration)?).await?;
        let lease: Lease = serde_json::from_slice(&answer.into_body().collect().await?.to_bytes())?;
        Ok(Duration::from_millis(lease.lease_ms))
    }

    /// Has the sandbox's identity hold for another lease.
    pub async fn renew(&self, machine: &str) -> anyhow::Result<()> {
        self.call(Method::PUT, &format!("/v1/leases/{machine}"), Vec::new()).await?;
        Ok(())
    }

    /// Ends the sandbox's identity.
    pub async fn unregister(&self, machine: &str) -> anyhow::Result<()> {
        self.call(Method::DELETE, &format!("/v1/machines/{machine}"), Vec::new()).await?;
        Ok(())
    }

    /// The audit events so far, and with `follow` those from now on.
    pub async fn audit(
        &self,
        machine: Option<&str>,
        follow: bool,
    ) -> anyhow::Result<impl Stream<Item = anyhow::Result<AuditEvent>> + Send + Unpin + use<>> {
        let machine = machine.unwrap_or_default();
        let follow = if follow { "&follow=1" } else { "" };
        let answer =
            self.call(Method::GET, &format!("/v1/audit?machine={machine}{follow}"), Vec::new()).await?;
        let bytes = answer.into_body().into_data_stream().map(|piece| piece.map_err(std::io::Error::other));
        let lines = tokio_util::codec::FramedRead::new(
            tokio_util::io::StreamReader::new(bytes),
            tokio_util::codec::LinesCodec::new_with_max_length(1 << 20),
        );
        Ok(Box::pin(lines.map(|line| Ok(serde_json::from_str(&line?)?))))
    }
}
