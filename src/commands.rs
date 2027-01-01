//! What each subcommand does.

use std::io::{IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use virtax::{Ended, Exec, MachineId, PointId, Signal, Terminal, Typed, Written};

use crate::admin::{self, Admin};
use crate::audit::{self, AuditEvent, AuditLog, Kind};
use crate::broker::{Broker, Secret};
use crate::config::{Home, State};
use crate::freeze::FreezeController;
use crate::identity::{Registration, Registry, Resolver};
use crate::policy::{Action, Policy, PolicySpec};
use crate::proxy::{Parts, Proxy, Upstream};
use crate::virtax_ctrl::{Forked, NET, Template, VirtaxCtrl, boot_disk};

/// What a guest is given in place of a key, as some agents do not start without one.
pub const PLACEHOLDER: &str = "zerokeys-placeholder";
/// What `run` exits with when the sandbox was frozen.
pub const FROZEN_EXIT: i32 = 42;

pub struct Init {
    pub image: String,
    pub policy: PathBuf,
    pub service_address: Ipv4Addr,
    pub proxy_port: u16,
    pub proxy_image: String,
    pub service_api: Option<String>,
    pub cpus: u32,
    pub memory_gib: u32,
}

pub async fn init(home: &Home, asked: Init) -> anyhow::Result<()> {
    let say = |text: &str| eprintln!("zerokeys: {text}");
    let policy = Policy::load(&asked.policy)?;
    let broker = Broker::from_env();
    let api_key = broker.secret("VIRTAX_API_KEY").context("set VIRTAX_API_KEY")?.clone();
    let service_api =
        asked.service_api.or_else(|| std::env::var("VIRTAX_API").ok()).context("set VIRTAX_API")?;
    let virtax = VirtaxCtrl::from_env().await?;

    let authority = home.authority_or_new()?;
    say(&format!("the local root CA is {}", home.file("zerokeys-ca.crt").display()));

    let mut secrets = vec![
        ("ZEROKEYS_CA_KEY".to_owned(), Secret::new(authority.key_pem())),
        ("ZEROKEYS_ADMIN_TOKEN".to_owned(), Secret::new(home.admin_token()?)),
        ("VIRTAX_API_KEY".to_owned(), api_key),
    ];
    for (name, credential) in &policy.spec().credentials {
        match broker.secret(&credential.env) {
            _ if secrets.iter().any(|(kept, _)| *kept == credential.env) => {}
            Some(value) => secrets.push((credential.env.clone(), value.clone())),
            None => say(&format!(
                "{} is not set here: requests that need the credential {name:?} will be refused",
                credential.env
            )),
        }
    }
    let before = home.state().ok();
    let store =
        virtax.keep_secrets(before.as_ref().map(|state| state.secret_store.as_str()), &secrets).await?;
    say(&format!("the cluster's secret store {store} holds {} secrets for the proxy", secrets.len()));

    let network = virtax.network("zerokeys-template").await?;
    say(&format!("the locked-down network is {network}"));
    let proxy = format!("http://{}:{}", asked.service_address, asked.proxy_port);
    let point = virtax
        .template(
            &network,
            &Template {
                image: &asked.image,
                cpus: asked.cpus,
                memory_gib: asked.memory_gib,
                proxy: &proxy,
                ca_pem: authority.certificate_pem(),
            },
            &say,
        )
        .await?;
    say(&format!("the template point is {point}"));

    home.keep_state(&State {
        image: asked.image,
        service_address: asked.service_address,
        proxy_port: asked.proxy_port,
        network: network.to_string(),
        template_point: point.to_string(),
        secret_store: store.to_string(),
    })?;

    let service = service_toml(&Service {
        at: asked.service_address,
        port: asked.proxy_port,
        image: &asked.proxy_image,
        store: store.as_ref(),
        secrets: &secrets.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(),
        ca: authority.certificate_pem(),
        api: &service_api,
        policy: policy.spec(),
    })?;
    let path = home.file("host-service.toml");
    crate::config::write_private(&path, service.as_bytes())?;
    eprintln!(
        "\nzerokeys: one step is left. The proxy is a Virtax host service, so add it to your cluster:\n\
         \n    cat {} >> cluster.toml\n    virtax-install up cluster.toml\n\
         \nOn a cluster of one server, stop its machines first. Then: zerokeys run --policy {} --name agent-1 -- <command>",
        path.display(),
        asked.policy.display(),
    );
    Ok(())
}

pub struct Service<'a> {
    pub at: Ipv4Addr,
    pub port: u16,
    pub image: &'a str,
    pub store: &'a str,
    pub secrets: &'a [&'a str],
    pub ca: &'a str,
    pub api: &'a str,
    pub policy: &'a PolicySpec,
}

/// What the host service reads from the file its worker names with `--config=`.
#[derive(Serialize, Deserialize)]
struct ServiceConfig {
    port: u16,
    policy: PolicySpec,
}

/// The `[[cluster.host_services]]` entry for `cluster.toml`. It holds no
/// secret: only where in the cluster's store each one is.
pub fn service_toml(service: &Service<'_>) -> anyhow::Result<String> {
    let mut variables = toml::Table::new();
    variables.insert("VIRTAX_API".to_owned(), service.api.into());
    variables.insert("ZEROKEYS_CA_CERT".to_owned(), service.ca.into());
    for name in service.secrets {
        let mut secret = toml::Table::new();
        secret.insert("store".to_owned(), service.store.into());
        secret.insert("name".to_owned(), (*name).into());
        variables.insert((*name).to_owned(), secret.into());
    }
    let mut entry = toml::Table::new();
    entry.insert("name".to_owned(), "zerokeys".into());
    entry.insert("at".to_owned(), service.at.to_string().into());
    entry.insert("image".to_owned(), service.image.into());
    let config = ServiceConfig { port: service.port, policy: service.policy.clone() };
    entry.insert("config".to_owned(), toml::Value::try_from(config)?);
    entry.insert("variables".to_owned(), variables.into());
    let mut cluster = toml::Table::new();
    cluster.insert("host_services".to_owned(), toml::Value::Array(vec![entry.into()]));
    let mut file = toml::Table::new();
    file.insert("cluster".to_owned(), cluster.into());
    Ok(format!("\n# The 0keys proxy, as `zerokeys init` wrote it.\n{}", toml::to_string(&file)?))
}

pub struct Serve {
    pub policy: Option<PathBuf>,
    /// An address, as a worker gives it, or an address and a port.
    pub listen: String,
    /// The worker's socket, for a host service.
    pub worker: Option<PathBuf>,
    /// The file with the service's configuration, for a host service.
    pub config: Option<PathBuf>,
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Events {
    Stdout,
    Stderr,
    Off,
}

pub struct Run {
    pub policy: PathBuf,
    pub name: String,
    pub command: Vec<String>,
    pub admin: Option<String>,
    pub events: Option<Events>,
    pub terminal: bool,
    pub keep: bool,
    pub env: Vec<(String, String)>,
    pub user: Option<String>,
    pub workdir: Option<String>,
}

fn admin_of(home: &Home, given: Option<String>, state: &State) -> anyhow::Result<Admin> {
    Ok(Admin::new(given.unwrap_or_else(|| state.admin()), home.admin_token()?))
}

/// Gives the code to exit with.
pub async fn run(home: &Home, asked: Run) -> anyhow::Result<i32> {
    let state = home.state()?;
    let policy = Policy::load(&asked.policy)?;
    let broker = Broker::from_env();
    let environment = sandbox_environment(policy.spec(), &broker, &asked.env)?;
    let admin = admin_of(home, asked.admin.clone(), &state)?;
    // Asked before anything is made: without the proxy there is no sandbox.
    let _ = admin.audit(Some("none"), false).await?;

    let virtax = VirtaxCtrl::from_env().await?;
    let point: PointId = state.template_point.parse()?;
    let started = std::time::Instant::now();
    let sandbox = virtax.fork(&point, &asked.name).await?;
    eprintln!(
        "zerokeys: {} ({}) at {} is up after {} ms, with no secrets and no way out but the proxy",
        asked.name,
        sandbox.machine,
        sandbox.address,
        started.elapsed().as_millis()
    );
    let ended = run_in(&virtax, &admin, &sandbox, &asked, policy.spec(), environment).await;

    let frozen = matches!(ended, Ok(FROZEN_EXIT));
    if frozen || asked.keep {
        eprintln!("zerokeys: the sandbox {} is kept, on the network {}", sandbox.machine, sandbox.network);
    } else {
        let id = sandbox.machine.to_string();
        if let Err(error) = virtax.destroy(&sandbox.machine, &sandbox.network).await {
            eprintln!("zerokeys: the sandbox {id} is left behind: {error:#}");
        }
        let _ = admin.unregister(&id).await;
    }
    ended
}

/// What the command is given: placeholders where an agent looks for its keys,
/// and what `--env` says, unless that would bring a real key into the sandbox.
pub fn sandbox_environment(
    policy: &PolicySpec,
    broker: &Broker,
    given: &[(String, String)],
) -> anyhow::Result<Vec<(String, String)>> {
    let mut env: Vec<(String, String)> = policy
        .credentials
        .values()
        .map(|credential| (credential.env.clone(), PLACEHOLDER.to_owned()))
        .collect();
    for (name, value) in given {
        let secret = policy
            .credentials
            .values()
            .filter_map(|credential| broker.secret(&credential.env))
            .chain(broker.secret("VIRTAX_API_KEY"))
            .any(|secret| value.contains(secret.expose()));
        if secret {
            bail!("--env {name} holds a real credential of this host, and a sandbox gets none");
        }
        env.push((name.clone(), value.clone()));
    }
    Ok(env)
}

async fn run_in(
    virtax: &VirtaxCtrl,
    admin: &Admin,
    sandbox: &Forked,
    asked: &Run,
    policy: &PolicySpec,
    environment: Vec<(String, String)>,
) -> anyhow::Result<i32> {
    let machine = sandbox.machine.to_string();
    let lease = admin
        .register(&Registration {
            machine_id: machine.clone(),
            name: asked.name.clone(),
            peer_ip: sandbox.address,
            policy: Some(policy.clone()),
            frozen: false,
            lease_ends: Default::default(),
        })
        .await?;
    // The identity holds only while this process is there to renew it.
    let _renewing = Renewing(tokio::spawn({
        let (admin, machine) = (admin.clone(), machine.clone());
        async move {
            loop {
                tokio::time::sleep(lease / 4).await;
                if let Err(error) = admin.renew(&machine).await {
                    tracing::debug!("the sandbox's identity was not renewed: {error:#}");
                }
            }
        }
    }));
    let mut events = admin.audit(Some(&machine), true).await?;

    let mut exec = Exec::new(asked.command.iter().cloned());
    for (name, value) in environment {
        exec = exec.env(name, value);
    }
    if let Some(user) = &asked.user {
        exec = exec.user(user);
    }
    if let Some(workdir) = &asked.workdir {
        exec = exec.cwd(workdir);
    }
    let _raw = if asked.terminal {
        let (columns, rows) = crossterm::terminal::size().unwrap_or((80, 24));
        exec = exec.terminal(Terminal::new(columns.into(), rows.into()));
        Some(RawMode::enter()?)
    } else {
        None
    };
    // A program that draws on the whole terminal is not written over.
    let shown = asked.events.unwrap_or(if asked.terminal { Events::Off } else { Events::Stdout });
    let typed = typed(asked.terminal)?;
    let mut written = Box::pin(virtax.exec(&sandbox.machine, exec, typed).await?);

    let mut code = None;
    loop {
        tokio::select! {
            // Events first: a frozen machine says nothing more by itself.
            biased;
            event = events.next() => match event {
                Some(Ok(event)) => {
                    show(&event, shown);
                    if event.decision == Action::Freeze {
                        drop(_raw);
                        frozen(event, &mut events, shown).await;
                        return Ok(FROZEN_EXIT);
                    }
                }
                Some(Err(error)) => return Err(error.context("the audit stream broke")),
                None => bail!("the proxy ended the audit stream: nothing watches the sandbox any more"),
            },
            next = written.next(), if code.is_none() => match next {
                Some(Ok(Written::Output(bytes))) => put(&mut std::io::stdout(), &bytes)?,
                Some(Ok(Written::Errors(bytes))) => put(&mut std::io::stderr(), &bytes)?,
                Some(Ok(Written::Exited(ended))) => code = Some(exit_code(&ended)),
                Some(Ok(_)) => {}
                Some(Err(error)) => return Err(error).context("the command's output broke"),
                None => bail!("the command did not say how it ended"),
            },
            // What the command did last may still be on its way here.
            () = tokio::time::sleep(Duration::from_millis(300)), if code.is_some() => {
                return Ok(code.unwrap_or_default());
            }
        }
    }
}

/// Tells of the freeze, and waits for its point.
async fn frozen(
    violation: AuditEvent,
    events: &mut (impl tokio_stream::Stream<Item = anyhow::Result<AuditEvent>> + Unpin),
    shown: Events,
) {
    eprintln!(
        "\nzerokeys: POLICY VIOLATION: {} {}{} (rule {}): the sandbox is cut off and being frozen",
        violation.method.escape_default(),
        violation.host.escape_default(),
        violation.path.escape_default(),
        violation.matched_rule.escape_default()
    );
    let mut event = Some(violation);
    let point = tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            if let Some(event) = event.take().filter(|event| event.event == Kind::Freeze) {
                return Some(event);
            }
            let next = events.next().await?.ok()?;
            show(&next, shown);
            event = Some(next);
        }
    })
    .await;
    match point.ok().flatten().and_then(|event| event.forensic_point_id) {
        Some(point) => eprintln!("zerokeys: frozen into {point}. Look at it with: zerokeys inspect {point}"),
        None => {
            eprintln!("zerokeys: there is no forensic point yet. Follow it with: zerokeys audit --follow")
        }
    }
}

fn show(event: &AuditEvent, to: Events) {
    match to {
        Events::Stdout => println!("{}", audit::line(event, std::io::stdout().is_terminal())),
        Events::Stderr => eprintln!("{}", audit::line(event, std::io::stderr().is_terminal())),
        Events::Off => {}
    }
}

fn put(to: &mut impl Write, bytes: &[u8]) -> anyhow::Result<()> {
    to.write_all(bytes)?;
    to.flush()?;
    Ok(())
}

fn exit_code(ended: &Ended) -> i32 {
    match ended {
        Ended::Code(code) => *code,
        Ended::Signal(_) => 128,
    }
}

/// Renews an identity until it is dropped.
struct Renewing(tokio::task::JoinHandle<()>);

impl Drop for Renewing {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct RawMode;

impl RawMode {
    fn enter() -> anyhow::Result<Self> {
        if !std::io::stdin().is_terminal() {
            bail!("--tty needs a terminal");
        }
        crossterm::terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = crossterm::terminal::disable_raw_mode();
    }
}

/// What is typed here, for the command: its input when it has a terminal or a
/// pipe, and this terminal's signals.
fn typed(terminal: bool) -> anyhow::Result<ReceiverStream<Typed>> {
    let (send, typed) = tokio::sync::mpsc::channel(64);
    if terminal || !std::io::stdin().is_terminal() {
        let send = send.clone();
        // A thread of its own: a read of a terminal cannot be called off.
        std::thread::spawn(move || {
            use std::io::Read;
            let mut piece = [0u8; 8192];
            loop {
                match std::io::stdin().read(&mut piece) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        if send.blocking_send(Typed::Chunk(piece[..read].to_vec())).is_err() {
                            return;
                        }
                    }
                }
            }
            let _ = send.blocking_send(Typed::End);
        });
    } else {
        let _ = send.try_send(Typed::End);
    }
    let mut resized = signal(SignalKind::window_change())?;
    let mut interrupted = signal(SignalKind::interrupt())?;
    let mut terminated = signal(SignalKind::terminate())?;
    tokio::spawn(async move {
        loop {
            let next = tokio::select! {
                _ = resized.recv() => {
                    let Ok((columns, rows)) = crossterm::terminal::size() else { continue };
                    if !terminal { continue }
                    Typed::Resize(Terminal::new(columns.into(), rows.into()))
                }
                _ = interrupted.recv() => Typed::Signal(Signal::Int),
                _ = terminated.recv() => Typed::Signal(Signal::Term),
            };
            if send.send(next).await.is_err() {
                return;
            }
        }
    });
    Ok(ReceiverStream::new(typed))
}

pub struct Audit {
    pub machine: Option<String>,
    pub follow: bool,
    pub json: bool,
    pub admin: Option<String>,
    /// A log to read in place of the proxy's answer.
    pub file: Option<PathBuf>,
}

pub async fn audit(home: &Home, asked: Audit) -> anyhow::Result<()> {
    let colour = std::io::stdout().is_terminal();
    let show = |event: &AuditEvent| -> anyhow::Result<()> {
        let line = if asked.json { serde_json::to_string(event)? } else { audit::line(event, colour) };
        match writeln!(std::io::stdout(), "{line}") {
            Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => std::process::exit(0),
            other => Ok(other?),
        }
    };
    if let Some(path) = &asked.file {
        if asked.follow {
            bail!("--follow asks the proxy, so it does not go with --file");
        }
        let file = std::fs::File::open(path).with_context(|| format!("cannot read {}", path.display()))?;
        for event in audit::read(file) {
            if asked.machine.is_none() || event.machine_id == asked.machine {
                show(&event)?;
            }
        }
        return Ok(());
    }
    let admin = admin_of(home, asked.admin.clone(), &home.state()?)?;
    let mut events = admin.audit(asked.machine.as_deref(), asked.follow).await?;
    while let Some(event) = events.next().await {
        show(&event?)?;
    }
    Ok(())
}

pub async fn inspect(home: &Home, point: &str, admin: Option<String>) -> anyhow::Result<()> {
    let id: PointId = point.parse().with_context(|| format!("{point:?} is no point's id"))?;
    let found = VirtaxCtrl::from_env().await?.point(&id).await?;
    let boot = boot_disk(&found).context("the point has no boot disk")?;
    let machine: &MachineId = &found.of;

    println!("Point:      {id} ({})", found.name.escape_default());
    println!("Machine:    {machine}");
    println!("State:      {:?}", found.state);
    // The audit log says most. The point's own labels are there without it.
    let logged = violation(home, admin, &id).await.unwrap_or_else(|error| {
        eprintln!("zerokeys: the audit log cannot be read, so this is from the point's labels: {error:#}");
        None
    });
    if let Some(event) = logged {
        println!(
            "Violation:  {} {}{}",
            event.method.escape_default(),
            event.host.escape_default(),
            event.path.escape_default()
        );
        println!("Rule:       {}", event.matched_rule.escape_default());
        println!("At:         {}", event.timestamp.to_rfc3339());
        println!("Peer:       {}", event.peer_ip.escape_default());
        if let Some(reason) = event.reason {
            println!("Note:       {}", reason.escape_default());
        }
    } else {
        for (title, label) in [
            ("Method", "zerokeys-method"),
            ("Host", "zerokeys-host"),
            ("Path", "zerokeys-path"),
            ("Rule", "zerokeys-rule"),
            ("At", "zerokeys-at"),
        ] {
            let value = found.labels.get(label).map_or("unknown", String::as_str);
            println!("{:<12}{}", format!("{title}:"), value.escape_default());
        }
    }
    println!("\n{}", fork_commands(&id, boot));
    Ok(())
}

async fn violation(
    home: &Home,
    admin: Option<String>,
    point: &PointId,
) -> anyhow::Result<Option<AuditEvent>> {
    let mut events = admin_of(home, admin, &home.state()?)?.audit(None, false).await?;
    while let Some(event) = events.next().await {
        let event = event?;
        if event.forensic_point_id.as_deref() == Some(point.as_ref()) {
            return Ok(Some(event));
        }
    }
    Ok(None)
}

/// How to look at the frozen machine: a fork of it, alone on a network of its
/// own, with nothing let out and no standing with the proxy.
fn fork_commands(point: &PointId, boot: &virtax::DiskId) -> String {
    format!(
        "To look inside, start a copy that reaches nothing. The agent in it carries on from the violation:\n\
         \n\
         NET=$(vx network create --name inspect-{point} --json | jq -r .id)\n\
         BOOT=$(vx disk copy {boot} --name inspect-{point} --json | jq -r .id)\n\
         vx disk wait \"$BOOT\"\n\
         M=$(vx machine create \"$BOOT\" --point {point} --name inspect --net \"{NET}=$NET\" --egress '{NET}=none' --wait --json | jq -r .id)\n\
         vx machine exec \"$M\" -- ps aux\n\
         vx machine exec \"$M\" -- sh"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> PolicySpec {
        PolicySpec::load(concat!(env!("CARGO_MANIFEST_DIR"), "/policy.example.yaml").as_ref()).unwrap()
    }

    #[test]
    fn a_sandbox_is_given_placeholders_and_never_a_real_key() {
        let broker = Broker::new([("GITHUB_TOKEN".to_owned(), "ghp_real".to_owned())]);
        let env = sandbox_environment(&policy(), &broker, &[("DEBUG".to_owned(), "1".to_owned())]).unwrap();
        assert!(env.contains(&("GITHUB_TOKEN".to_owned(), PLACEHOLDER.to_owned())));
        assert!(env.contains(&("DEBUG".to_owned(), "1".to_owned())));
        let url = ("REMOTE".to_owned(), "https://x:ghp_real@github.com".to_owned());
        let error = sandbox_environment(&policy(), &broker, &[url]).unwrap_err();
        assert!(!format!("{error:#}").contains("ghp_real"));
    }

    #[test]
    fn the_host_services_entry_adds_to_a_cluster_file_and_reads_back() {
        let service = service_toml(&Service {
            at: Ipv4Addr::new(10, 64, 255, 200),
            port: 8080,
            image: "ghcr.io/fozagtx/0keys:latest",
            store: "sto_1",
            secrets: &["VIRTAX_API_KEY", "GITHUB_TOKEN"],
            ca: "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n",
            api: "203.0.113.10",
            policy: &policy(),
        })
        .unwrap();
        let before = "[cluster]\nat = \"203.0.113.10\"\n[cluster.worker]\noutside = \"eth0\"\n[[ingress]]\nname = \"ingress-0\"\n";
        let file: toml::Table = toml::from_str(&format!("{before}{service}")).unwrap();
        let entry = &file["cluster"]["host_services"][0];
        assert_eq!(entry["at"].as_str(), Some("10.64.255.200"));
        assert_eq!(entry["variables"]["GITHUB_TOKEN"]["store"].as_str(), Some("sto_1"));
        let config = serde_json::to_string(&entry["config"]).unwrap();
        let read: ServiceConfig = serde_json::from_str(&config).unwrap();
        assert_eq!(read.policy, policy());
    }
}
