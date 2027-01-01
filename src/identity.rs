//! Who is calling: a peer's address to the Virtax machine that has it.
//!
//! As a host service, the proxy asks the worker (`WhoIs`), which knows which
//! machine has an address. A machine must also have been registered by
//! `zerokeys run`: the proxy serves no other machine of the cluster.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::Context;
use chrono::{DateTime, Utc};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tonic::transport::{Channel, Endpoint, Uri};
use virtax_cluster_proto::WhoIsRequest;
use virtax_cluster_proto::hosted_client::HostedClient;

use crate::policy::{Policy, PolicySpec};

/// How long a sandbox's identity holds unless it is renewed. `run` renews it
/// while it watches the sandbox, so an agent nobody watches loses its access.
pub const LEASE: Duration = Duration::from_secs(120);

/// A sandbox as `run` registers it, and as the proxy keeps it.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub machine_id: String,
    pub name: String,
    pub peer_ip: IpAddr,
    /// The sandbox's own policy, in place of the proxy's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicySpec>,
    /// Frozen: nothing of it is let through any more, whatever it is doing.
    #[serde(default)]
    pub frozen: bool,
    /// When its identity ends. The registry alone sets it, by its own clock.
    #[serde(default)]
    pub lease_ends: DateTime<Utc>,
}

/// A registered sandbox, its policy ready to judge by.
#[derive(Debug)]
pub struct Sandbox {
    pub registration: Registration,
    pub policy: Option<Policy>,
}

impl Sandbox {
    /// Whether its lease has ended.
    pub fn expired(&self) -> bool {
        self.registration.lease_ends <= Utc::now()
    }
}

/// Why a sandbox was not registered.
#[derive(Debug, thiserror::Error)]
pub enum RegisterError {
    #[error("this machine is frozen: it stays so until it is taken out of the registry")]
    Frozen,
    #[error("another sandbox has the address {0}")]
    AddressTaken(IpAddr),
    #[error("its policy is refused: {0:#}")]
    Policy(anyhow::Error),
    #[error("the registry cannot be kept: {0:#}")]
    Unkept(anyhow::Error),
}

/// The sandboxes the proxy serves. Kept on disk, so that a proxy that starts
/// again still knows them, and still refuses the frozen ones.
pub struct Registry {
    path: PathBuf,
    /// How long each registration and renewal lasts: [`LEASE`], outside tests.
    pub lease: Duration,
    sandboxes: Mutex<BTreeMap<String, Arc<Sandbox>>>,
}

impl Registry {
    /// Reads the sandboxes kept in this file.
    pub fn open(path: PathBuf) -> anyhow::Result<Self> {
        let kept: Vec<Registration> = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("{} cannot be read", path.display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => return Err(error).context(format!("{}", path.display())),
        };
        let mut sandboxes = BTreeMap::new();
        for registration in kept {
            let policy = registration.policy.clone().map(Policy::compile).transpose()?;
            sandboxes.insert(registration.machine_id.clone(), Arc::new(Sandbox { registration, policy }));
        }
        Ok(Self { path, lease: LEASE, sandboxes: Mutex::new(sandboxes) })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Arc<Sandbox>>> {
        self.sandboxes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn keep(&self, sandboxes: &BTreeMap<String, Arc<Sandbox>>) -> anyhow::Result<()> {
        let all: Vec<&Registration> = sandboxes.values().map(|one| &one.registration).collect();
        crate::config::write_private(&self.path, &serde_json::to_vec_pretty(&all)?)
    }

    /// Gives a machine its identity. A frozen one is refused.
    pub fn register(&self, mut registration: Registration) -> Result<(), RegisterError> {
        let policy =
            registration.policy.clone().map(Policy::compile).transpose().map_err(RegisterError::Policy)?;
        registration.frozen = false;
        registration.lease_ends = Utc::now() + self.lease;
        let mut sandboxes = self.lock();
        for (id, other) in sandboxes.iter() {
            if *id == registration.machine_id {
                if other.registration.frozen {
                    return Err(RegisterError::Frozen);
                }
            } else if other.registration.peer_ip == registration.peer_ip {
                return Err(RegisterError::AddressTaken(registration.peer_ip));
            }
        }
        let id = registration.machine_id.clone();
        sandboxes.insert(id.clone(), Arc::new(Sandbox { registration, policy }));
        self.keep(&sandboxes).map_err(|error| {
            sandboxes.remove(&id);
            RegisterError::Unkept(error)
        })
    }

    /// Has the sandbox's identity hold for another lease. A frozen one has
    /// none to renew: says whether this one had.
    pub fn renew(&self, machine: &str) -> bool {
        let mut sandboxes = self.lock();
        let Some(found) = sandboxes.get(machine).filter(|one| !one.registration.frozen) else {
            return false;
        };
        let mut registration = found.registration.clone();
        registration.lease_ends = Utc::now() + self.lease;
        let policy = found.policy.clone();
        sandboxes.insert(machine.to_owned(), Arc::new(Sandbox { registration, policy }));
        if let Err(error) = self.keep(&sandboxes) {
            tracing::error!(%error, "the registry could not be written");
        }
        true
    }

    /// Ends a machine's identity: says whether it had one.
    pub fn remove(&self, machine: &str) -> bool {
        let mut sandboxes = self.lock();
        let removed = sandboxes.remove(machine).is_some();
        if removed && let Err(error) = self.keep(&sandboxes) {
            tracing::error!(%error, "the registry could not be written");
        }
        removed
    }

    /// The sandbox of this machine.
    pub fn get(&self, machine: &str) -> Option<Arc<Sandbox>> {
        self.lock().get(machine).cloned()
    }

    /// The sandbox registered with this address.
    pub fn by_address(&self, address: IpAddr) -> Option<Arc<Sandbox>> {
        self.lock().values().find(|one| one.registration.peer_ip == address).cloned()
    }

    /// Marks it frozen: from this call on the proxy lets nothing of it out. Of
    /// any number of calls for a machine, only the first gives `true`.
    pub fn freeze(&self, machine: &str) -> bool {
        let mut sandboxes = self.lock();
        let Some(found) = sandboxes.get(machine).filter(|one| !one.registration.frozen) else {
            return false;
        };
        let mut registration = found.registration.clone();
        registration.frozen = true;
        let policy = found.policy.clone();
        sandboxes.insert(machine.to_owned(), Arc::new(Sandbox { registration, policy }));
        if let Err(error) = self.keep(&sandboxes) {
            tracing::error!(%error, "the registry could not be written");
        }
        true
    }

    /// The ids of every machine registered.
    pub fn machines(&self) -> HashSet<String> {
        self.lock().keys().cloned().collect()
    }
}

/// How an address becomes a machine.
#[derive(Clone)]
pub enum Resolver {
    /// The worker's own answer, on the socket it names with `--worker=`.
    Worker(HostedClient<Channel>),
    /// The registry alone, where there is no worker to ask.
    Registry,
}

impl Resolver {
    /// Asks the worker that listens on this socket.
    pub fn worker(socket: PathBuf) -> anyhow::Result<Self> {
        let channel = Endpoint::try_from("http://worker.invalid")?
            .timeout(std::time::Duration::from_secs(5))
            .connect_with_connector_lazy(tower::service_fn(move |_: Uri| {
                let socket = socket.clone();
                async move { tokio::net::UnixStream::connect(socket).await.map(TokioIo::new) }
            }));
        Ok(Self::Worker(HostedClient::new(channel)))
    }

    /// The worker's machine at this address; none when no machine has it.
    /// A worker that cannot be asked is an error, never a "none".
    pub async fn machine_at(&self, address: IpAddr) -> anyhow::Result<Option<String>> {
        let Self::Worker(worker) = self else {
            return Ok(None);
        };
        let request = WhoIsRequest { address: address.to_canonical().to_string() };
        match worker.clone().who_is(request).await {
            Ok(placed) => Ok(Some(placed.into_inner().id)),
            Err(status) if status.code() == tonic::Code::NotFound => Ok(None),
            Err(status) => Err(anyhow::anyhow!("the worker did not say who calls: {}", status.message())),
        }
    }

    /// The registered sandbox that calls from this address.
    pub async fn sandbox(
        &self,
        address: IpAddr,
        registry: &Registry,
    ) -> anyhow::Result<Option<Arc<Sandbox>>> {
        let address = address.to_canonical();
        match self {
            Self::Registry => Ok(registry.by_address(address)),
            Self::Worker(_) => Ok(self.machine_at(address).await?.and_then(|machine| registry.get(&machine))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "127.0.0.2";
    const OTHER: &str = "127.0.0.3";

    /// A sandbox at this address. There is no VM here, so the address is its id too.
    fn registration(address: &str) -> Registration {
        Registration {
            machine_id: address.to_owned(),
            name: String::new(),
            peer_ip: address.parse().unwrap(),
            policy: None,
            frozen: false,
            lease_ends: Default::default(),
        }
    }

    #[tokio::test]
    async fn a_frozen_machine_stays_frozen_over_a_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("registry.json");
        let registry = Registry::open(path.clone()).unwrap();
        registry.register(registration(ONE)).unwrap();
        registry.freeze(ONE);
        let again = Registry::open(path).unwrap();
        let found = Resolver::Registry
            .sandbox(format!("::ffff:{ONE}").parse().unwrap(), &again)
            .await
            .unwrap()
            .unwrap();
        assert!(found.registration.frozen);
        assert!(matches!(again.register(registration(ONE)), Err(RegisterError::Frozen)));
        assert!(matches!(
            again.register(Registration { machine_id: OTHER.to_owned(), ..registration(ONE) }),
            Err(RegisterError::AddressTaken(_))
        ));
        assert!(!again.renew(ONE), "a frozen sandbox has no identity to renew");
        let none = Resolver::Registry.sandbox(OTHER.parse().unwrap(), &again).await;
        assert!(none.unwrap().is_none());
    }

    #[test]
    fn simultaneous_violations_freeze_a_machine_once() {
        let directory = tempfile::tempdir().unwrap();
        let registry = Registry::open(directory.path().join("registry.json")).unwrap();
        registry.register(registration(ONE)).unwrap();
        registry.register(registration(OTHER)).unwrap();
        let first = std::thread::scope(|scope| {
            let calls: Vec<_> = (0..50)
                .map(|at| {
                    let machine = if at % 2 == 0 { ONE } else { OTHER };
                    scope.spawn(|| registry.freeze(machine))
                })
                .collect();
            calls.into_iter().map(|call| u32::from(call.join().unwrap())).sum::<u32>()
        });
        assert_eq!(first, 2, "one for each machine");
        assert!(!registry.freeze("127.0.0.4"), "no such sandbox");
    }

    #[test]
    fn an_identity_ends_by_itself_unless_it_is_renewed() {
        let directory = tempfile::tempdir().unwrap();
        let mut registry = Registry::open(directory.path().join("registry.json")).unwrap();
        registry.lease = Duration::ZERO;
        // What the caller says of its lease counts for nothing.
        let mut asked = registration(ONE);
        asked.lease_ends = Utc::now() + Duration::from_secs(3600);
        registry.register(asked).unwrap();
        assert!(registry.get(ONE).unwrap().expired());
        registry.lease = LEASE;
        assert!(registry.renew(ONE));
        assert!(!registry.get(ONE).unwrap().expired());
        assert!(!registry.renew(OTHER));
    }
}
