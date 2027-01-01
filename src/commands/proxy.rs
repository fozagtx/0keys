//! `zerokeys proxy`: puts the gateway together and serves it, as a Virtax
//! worker starts it or by hand.

use std::io::IsTerminal;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

use super::service::ServiceConfig;
use crate::admin;
use crate::audit::{self, AuditLog};
use crate::broker::{Broker, Secret};
use crate::config::Home;
use crate::freeze::FreezeController;
use crate::identity::{Registry, Resolver};
use crate::policy::Policy;
use crate::proxy::{Parts, Proxy, Upstream};
use crate::virtax_ctrl::VirtaxCtrl;

/// What `proxy` is asked for.
pub struct Serve {
    pub policy: Option<PathBuf>,
    /// An address, as a worker gives it, or an address and a port.
    pub listen: String,
    /// The worker's socket, for a host service.
    pub worker: Option<PathBuf>,
    /// The file with the service's configuration, for a host service.
    pub config: Option<PathBuf>,
}

/// Serves until it is told to end.
pub async fn proxy(home: &Home, asked: Serve) -> anyhow::Result<()> {
    let config: Option<ServiceConfig> = match &asked.config {
        Some(path) => {
            let text = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
            serde_json::from_slice::<Option<ServiceConfig>>(&text)
                .context("the service's configuration cannot be read")?
        }
        None => None,
    };
    let listen: SocketAddr = match asked.listen.parse() {
        Ok(listen) => listen,
        Err(_) => {
            let address: IpAddr =
                asked.listen.parse().with_context(|| format!("{:?} is no address", asked.listen))?;
            let port = config.as_ref().map_or(crate::config::PROXY_PORT, |config| config.port);
            SocketAddr::new(address, port)
        }
    };
    let policy = match (&asked.policy, config) {
        (Some(path), _) => Policy::load(path)?,
        (None, Some(config)) => Policy::compile(config.policy)?,
        (None, None) => bail!("give a policy with --policy"),
    };
    let resolver = match asked.worker {
        Some(socket) => Resolver::worker(socket)?,
        None => {
            tracing::warn!(
                "there is no --worker: callers are told apart by the registry alone, and Virtax machines cannot \
                 reach a port of a worker's own address. Run it as a host service for that"
            );
            Resolver::Registry
        }
    };
    let virtax = VirtaxCtrl::from_env().await?;
    let registry = Arc::new(Registry::open(home.registry())?);
    let audit = Arc::new(AuditLog::open(&home.audit())?);
    let freezer =
        Arc::new(FreezeController::new(Arc::new(virtax.clone()), Arc::clone(&registry), Arc::clone(&audit)));
    let token = Secret::new(home.admin_token()?);
    let broker = Broker::from_env();
    for (name, credential) in &policy.spec().credentials {
        if broker.secret(&credential.env).is_none() {
            tracing::warn!(credential = name, env = credential.env, "the credential is not set up");
        }
    }
    let proxy = Proxy::new(Parts {
        policy,
        broker,
        authority: home.authority()?,
        registry: Arc::clone(&registry),
        resolver,
        audit: Arc::clone(&audit),
        freezer,
        upstream: Upstream::default(),
    })?;

    let (_, mut live) = audit.follow()?;
    tokio::spawn(async move {
        let colour = std::io::stdout().is_terminal();
        loop {
            match live.recv().await {
                Ok(event) => println!("{}", audit::line(&event, colour)),
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            }
        }
    });
    tokio::spawn(forget_the_removed(virtax, registry));

    let bind = |at: SocketAddr| async move {
        TcpListener::bind(at).await.with_context(|| format!("cannot listen on {at}"))
    };
    let listener = bind(listen).await?;
    let admin_at = SocketAddr::new(listen.ip(), listen.port() + 1);
    let admin = bind(admin_at).await?;
    tracing::info!(%listen, admin = %admin_at, audit = %home.audit().display(), "the 0keys proxy is up");
    tokio::spawn(admin::serve(Arc::clone(&proxy), token, admin));
    let mut ended = signal(SignalKind::terminate())?;
    tokio::select! {
        () = proxy.serve(listener) => {}
        _ = ended.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}

/// Takes sandboxes whose machines are gone out of the registry, as their
/// addresses may be given to other machines.
async fn forget_the_removed(virtax: VirtaxCtrl, registry: Arc<Registry>) {
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        // Read before the cluster is asked: what is registered later is not judged by it.
        let registered = registry.machines();
        if registered.is_empty() {
            continue;
        }
        match virtax.machines().await {
            Ok(there) => {
                for gone in registered.difference(&there) {
                    tracing::info!(machine = gone, "its machine is gone: taken out of the registry");
                    registry.remove(gone);
                }
            }
            Err(error) => tracing::warn!("the cluster's machines cannot be listed: {error:#}"),
        }
    }
}
