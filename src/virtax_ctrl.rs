//! Everything 0keys asks of the Virtax control plane, through its Rust SDK.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use anyhow::{Context, bail};
use async_trait::async_trait;
use chrono::Utc;
use tokio_stream::StreamExt;
use virtax::{
    Arrival, Bytes, Client, DiskId, Egress, Ended, Exec, Machine, MachineId, Net, NetworkId, Phase, Point,
    PointId, RemoveDisks, Size, StoreId, Written,
};

use crate::audit::{AuditEvent, kept};
use crate::broker::Secret;
use crate::freeze::{Freezer, Frozen};

/// The one net of every sandbox. A fork's nets line up with its point's by name.
pub const NET: &str = "eth0";
/// On everything 0keys makes, so that it can be found again.
pub const LABEL: &str = "zerokeys";
const CA_IN_GUEST: &str = "/usr/local/share/ca-certificates/zerokeys-ca.crt";
const BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Has the guest trust the CA with whatever its distribution brings. The
/// bundle is then completed by hand: an image without the tool may have none,
/// and every TLS connection of a sandbox ends at the proxy anyway.
const TRUST: &str = r#"set -eu
ca=/usr/local/share/ca-certificates/zerokeys-ca.crt
bundle=/etc/ssl/certs/ca-certificates.crt
if command -v update-ca-certificates >/dev/null 2>&1; then
  update-ca-certificates >/dev/null 2>&1 || true
elif command -v update-ca-trust >/dev/null 2>&1; then
  cp "$ca" /etc/pki/ca-trust/source/anchors/zerokeys-ca.crt && update-ca-trust || true
fi
mkdir -p "$(dirname "$bundle")"
mark=$(sed -n 3p "$ca")
grep -qF -- "$mark" "$bundle" 2>/dev/null || cat "$ca" >> "$bundle"
grep -qF -- "$mark" "$bundle"
"#;

/// 0keys' hold on the cluster.
#[derive(Clone)]
pub struct VirtaxCtrl {
    client: Client,
}

/// A sandbox as it was made, and what goes with it.
#[derive(Clone, Debug)]
pub struct Forked {
    pub machine: MachineId,
    pub address: IpAddr,
    pub network: NetworkId,
}

/// What a template is made from.
pub struct Template<'a> {
    pub image: &'a str,
    pub cpus: u32,
    pub memory_gib: u32,
    pub proxy: &'a str,
    pub ca_pem: &'a str,
}

/// A machine that got where it was asked to go, or why it did not.
fn arrived(arrival: Arrival, what: &str) -> anyhow::Result<Machine> {
    match arrival {
        Arrival::Arrived(machine) => Ok(machine),
        Arrival::CalledOff { why, .. } => bail!("{what} was called off: {why}"),
        Arrival::Overtaken(machine) => {
            bail!("{what} was overtaken: someone wants the machine {}", machine.wanted)
        }
    }
}

async fn within<T>(
    limit: Duration,
    what: &str,
    work: impl Future<Output = Result<T, virtax::Error>>,
) -> anyhow::Result<T> {
    tokio::time::timeout(limit, work)
        .await
        .with_context(|| format!("{what} took longer than {} s", limit.as_secs()))?
        .with_context(|| format!("{what} failed"))
}

const LONG: Duration = Duration::from_secs(900);
const START: Duration = Duration::from_secs(120);

/// The variables that send a guest's programs to the proxy and have them trust it.
pub fn guest_environment(proxy: &str) -> BTreeMap<String, String> {
    let local = "localhost,127.0.0.1,::1";
    let mut env = BTreeMap::new();
    for (name, value) in [
        ("HTTP_PROXY", proxy),
        ("HTTPS_PROXY", proxy),
        ("http_proxy", proxy),
        ("https_proxy", proxy),
        ("NO_PROXY", local),
        ("no_proxy", local),
        ("SSL_CERT_FILE", BUNDLE),
        ("CURL_CA_BUNDLE", BUNDLE),
        ("REQUESTS_CA_BUNDLE", BUNDLE),
        ("GIT_SSL_CAINFO", BUNDLE),
        ("NODE_EXTRA_CA_CERTS", CA_IN_GUEST),
        // Node's own fetch takes no notice of HTTPS_PROXY without this.
        ("NODE_USE_ENV_PROXY", "1"),
        ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
        ("ZEROKEYS_SANDBOX", "1"),
    ] {
        env.insert(name.to_owned(), value.to_owned());
    }
    env
}

impl VirtaxCtrl {
    /// Works through this client.
    pub fn new(client: Client) -> Self {
        Self { client }
    }

    /// Connects with `VIRTAX_API` and `VIRTAX_API_KEY`, as `vx` does.
    pub async fn from_env() -> anyhow::Result<Self> {
        let client = Client::from_env()
            .await
            .context("cannot connect to Virtax: set VIRTAX_API and VIRTAX_API_KEY")?;
        Ok(Self::new(client))
    }

    /// A network that nothing is on. Its machines reach each other whatever
    /// their egress, which is why every sandbox has one to itself.
    pub async fn network(&self, name: &str) -> anyhow::Result<NetworkId> {
        let network = self.client.networks().create().name(name).label(LABEL, "1").await?;
        Ok(network.id)
    }

    /// Boots the image with the proxy's settings and its CA trusted, and
    /// captures it warm. Nothing it holds is a secret.
    pub async fn template(
        &self,
        network: &NetworkId,
        template: &Template<'_>,
        say: &(dyn Fn(&str) + Sync),
    ) -> anyhow::Result<PointId> {
        say(&format!("making a disk from {}", template.image));
        let disk = within(
            LONG,
            "making the disk",
            self.client.disks().from_image(template.image).name("zerokeys-template").label(LABEL, "1").wait(),
        )
        .await?;
        if let virtax::DiskState::Failed { .. } = &disk.state {
            bail!("the disk could not be made: {:?}", disk.state);
        }

        say("booting the base machine, with no way out");
        let size = Size::new(template.cpus, Bytes::gib(template.memory_gib.into()));
        let mut create = self
            .client
            .machines()
            .create_oci(&disk.id, size)
            .name("zerokeys-template")
            .label(LABEL, "1")
            .command(["sh", "-c", "while :; do sleep 3600; done"])
            .net(Net::new(NET, network).egress(Egress::Nothing));
        for (name, value) in guest_environment(template.proxy) {
            create = create.env(name, value);
        }
        let base = create.await.context("the base machine was refused")?.id;
        let point = self.prepared(&base, template, say).await;
        // The point keeps all it needs of its own.
        let removed = self.remove_machine(&base).await;
        let point = point?;
        if let Err(error) = removed {
            say(&format!("the base machine {base} is left behind: {error:#}"));
        }
        Ok(point)
    }

    async fn prepared(
        &self,
        base: &MachineId,
        template: &Template<'_>,
        say: &(dyn Fn(&str) + Sync),
    ) -> anyhow::Result<PointId> {
        let machine = self.client.machine(base);
        within(START, "booting the base machine", machine.until(Phase::Running)).await?;

        say("installing the 0keys CA in the guest's trust store");
        let pem = template.ca_pem.as_bytes().to_vec();
        machine
            .fs()
            .user("root")
            .write(CA_IN_GUEST, tokio_stream::once(pem), Some(0o644), None)
            .await
            .context("the CA could not be written into the guest")?;
        self.must_run(base, TRUST).await.context("the guest does not trust the CA")?;

        // What the unpacking left in the page cache would be in every fork.
        self.must_run(base, "sync; echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true").await?;
        tokio::time::sleep(Duration::from_secs(3)).await;

        say("capturing the template point");
        let point = within(
            LONG,
            "capturing the template",
            machine.capture().name("zerokeys-template").label(LABEL, "template").wait(),
        )
        .await?;
        match point.state {
            virtax::PointState::Ready => Ok(point.id),
            other => bail!("the template point could not be kept: {other:?}"),
        }
    }

    async fn must_run(&self, machine: &MachineId, script: &str) -> anyhow::Result<()> {
        let exec = Exec::new(["sh", "-c", script]).user("root").timeout(Duration::from_secs(60));
        let mut written = self.client.machine(machine).exec(exec, tokio_stream::empty()).await?;
        let mut errors = Vec::new();
        while let Some(next) = written.next().await {
            match next? {
                Written::Errors(bytes) => errors.extend(bytes),
                Written::Exited(Ended::Code(0)) => return Ok(()),
                Written::Exited(ended) => bail!(
                    "a command in the guest ended with {ended:?}: {}",
                    String::from_utf8_lossy(&errors).trim()
                ),
                _ => {}
            }
        }
        bail!("a command in the guest did not say how it ended")
    }

    /// A fresh sandbox from the template: its own copy of the disk, its own
    /// network, and nothing it may send outside. What was made is taken away
    /// again when a later step fails.
    pub async fn fork(&self, point: &PointId, name: &str) -> anyhow::Result<Forked> {
        let network = self.network(&format!("zerokeys-{name}")).await?;
        let disk = match within(START, "copying the disk", self.client.point(point).boot_disk()).await {
            Ok(disk) => disk.id,
            Err(error) => {
                let _ = self.client.network(&network).remove().await;
                return Err(error);
            }
        };
        let created = self
            .client
            .machines()
            .create_from_point(point, &disk)
            .name(name)
            .label(LABEL, "sandbox")
            // Said outright: unsaid, a fork's net lets out what its point's did.
            .net(Net::new(NET, &network).egress(Egress::Nothing))
            .await;
        let machine = match created {
            Ok(machine) => machine.id,
            Err(error) => {
                let _ = self.client.disk(&disk).remove().await;
                let _ = self.client.network(&network).remove().await;
                return Err(error).context("the sandbox was refused");
            }
        };
        let started = async {
            let handle = self.client.machine(&machine);
            let machine = within(START, "starting the sandbox", handle.until(Phase::Running)).await?;
            address_of(&machine)
        };
        match started.await {
            Ok(address) => Ok(Forked { machine, address, network }),
            Err(error) => {
                if let Err(left) = self.destroy(&machine, &network).await {
                    tracing::warn!(%machine, "a sandbox that failed is left behind: {left:#}");
                }
                Err(error)
            }
        }
    }

    /// Runs a command in the machine, and gives what it writes.
    pub async fn exec<T>(
        &self,
        machine: &MachineId,
        exec: Exec,
        typed: T,
    ) -> anyhow::Result<impl tokio_stream::Stream<Item = Result<Written, virtax::Error>> + Send + use<T>>
    where
        T: tokio_stream::Stream<Item = virtax::Typed> + Send + 'static,
    {
        Ok(self.client.machine(machine).exec(exec, typed).await?)
    }

    async fn remove_machine(&self, machine: &MachineId) -> anyhow::Result<()> {
        let handle = self.client.machine(machine);
        arrived(
            within(START, "stopping the machine", async { handle.stop().force().wait().await }).await?,
            "the stop",
        )?;
        handle.remove().disks(RemoveDisks::All).await?;
        Ok(())
    }

    /// Removes a sandbox with its disk and its network.
    pub async fn destroy(&self, machine: &MachineId, network: &NetworkId) -> anyhow::Result<()> {
        self.remove_machine(machine).await?;
        self.client.network(network).remove().await?;
        Ok(())
    }

    /// The ids of every machine the cluster has.
    pub async fn machines(&self) -> anyhow::Result<std::collections::HashSet<String>> {
        let machines = self.client.machines().list().await?;
        Ok(machines.into_iter().map(|machine| machine.id.to_string()).collect())
    }

    /// A point, by its id.
    pub async fn point(&self, id: &PointId) -> anyhow::Result<Point> {
        Ok(self.client.points().get(id).await?)
    }

    /// Puts the secrets into the cluster's store for the host service, in the
    /// store that is there when it still is. The cluster never gives one back.
    pub async fn keep_secrets(
        &self,
        store: Option<&str>,
        secrets: &[(String, Secret)],
    ) -> anyhow::Result<StoreId> {
        if let Some(Ok(id)) = store.map(str::parse::<StoreId>)
            && self.client.secrets().get_store(&id).await.is_ok()
        {
            for (name, value) in secrets {
                self.client.store(&id).set(name, value.expose()).await?;
            }
            return Ok(id);
        }
        let mut create = self.client.secrets().create_store().name("zerokeys").label(LABEL, "1");
        for (name, value) in secrets {
            create = create.secret(name, value.expose());
        }
        Ok(create.await?.id)
    }

    /// Holds the machine still, then takes a point of it.
    ///
    /// The pause comes first: a paused machine can be captured, and that way
    /// the agent runs nothing between its violation and its capture. Where the
    /// pause fails, it is captured running and then stopped.
    pub async fn freeze_and_capture(
        &self,
        machine: &MachineId,
        violation: &AuditEvent,
    ) -> anyhow::Result<Frozen> {
        let handle = self.client.machine(machine);
        let paused = async {
            if handle.get().await?.phase == Phase::Paused {
                return anyhow::Ok(());
            }
            let arrival =
                within(Duration::from_secs(20), "the pause", async { handle.pause().wait().await }).await?;
            arrived(arrival, "the pause").map(drop)
        }
        .await;

        let mut capture = handle
            .capture()
            .name(format!("forensic-{machine}-{}", Utc::now().timestamp()))
            .label(LABEL, "forensic");
        for (name, value) in violation_labels(violation) {
            capture = capture.label(name, value);
        }
        let point = within(Duration::from_secs(30), "the capture", async { capture.await }).await?;

        let warning = match paused {
            Ok(()) => None,
            Err(error) => {
                tracing::error!(%machine, "the machine could not be paused: {error:#}");
                // A point whose machine stops before it is ready is lost.
                let ready = within(START, "keeping the point", self.client.point(&point.id).ready()).await;
                let stopped = within(START, "the stop", async { handle.stop().force().wait().await })
                    .await
                    .and_then(|arrival| arrived(arrival, "the stop"));
                Some(match (ready, stopped) {
                    (Ok(_), Ok(_)) => "the machine could not be paused, and was stopped".to_owned(),
                    (_, Err(error)) => format!("the machine still runs, cut off: {error:#}"),
                    (Err(error), Ok(_)) => {
                        format!("the machine was stopped, and the point may be lost: {error:#}")
                    }
                })
            }
        };
        Ok(Frozen { point_id: point.id.to_string(), warning })
    }
}

#[async_trait]
impl Freezer for VirtaxCtrl {
    async fn freeze_and_capture(&self, machine: &str, violation: &AuditEvent) -> anyhow::Result<Frozen> {
        let id: MachineId = machine.parse().context("the machine's id cannot be read")?;
        VirtaxCtrl::freeze_and_capture(self, &id, violation).await
    }
}

/// The violation on the point itself, so that it explains itself on a cluster
/// whose audit log is gone. A label's value holds 255 bytes.
fn violation_labels(violation: &AuditEvent) -> BTreeMap<String, String> {
    let cut = |text: &str| {
        let mut text: String = kept(text).chars().filter(|c| !c.is_control()).collect();
        while text.len() > 255 {
            text.pop();
        }
        text
    };
    BTreeMap::from([
        ("zerokeys-rule".to_owned(), cut(&violation.matched_rule)),
        ("zerokeys-method".to_owned(), cut(&violation.method)),
        ("zerokeys-host".to_owned(), cut(&violation.host)),
        ("zerokeys-path".to_owned(), cut(&violation.path)),
        ("zerokeys-at".to_owned(), violation.timestamp.to_rfc3339()),
    ])
}

fn address_of(machine: &Machine) -> anyhow::Result<IpAddr> {
    machine
        .shape
        .devices
        .iter()
        .find_map(|device| match device {
            virtax::Device::Net(net) if net.name == NET => net.address.as_deref(),
            _ => None,
        })
        .context("the sandbox was given no address")?
        .parse()
        .context("the sandbox's address cannot be read")
}

/// The point's boot disk.
pub fn boot_disk(point: &Point) -> Option<&DiskId> {
    point.disk("boot")
}
