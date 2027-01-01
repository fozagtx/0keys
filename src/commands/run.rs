//! `zerokeys run`: forks a sandbox, runs the command in it, and watches it
//! until it ends or is frozen.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::signal::unix::{SignalKind, signal};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::ReceiverStream;
use virtax::{Ended, Exec, PointId, Signal, Terminal, Typed, Written};

use super::admin_of;
use crate::admin::Admin;
use crate::audit::{self, AuditEvent, Kind};
use crate::broker::Broker;
use crate::config::Home;
use crate::identity::Registration;
use crate::policy::{Action, Policy, PolicySpec};
use crate::virtax_ctrl::{Forked, VirtaxCtrl};

/// What a guest is given in place of a key, as some agents do not start without one.
pub const PLACEHOLDER: &str = "zerokeys-placeholder";
/// What `run` exits with when the sandbox was frozen.
pub const FROZEN_EXIT: i32 = 42;

/// Where the live events of a run go.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Events {
    Stdout,
    Stderr,
    Off,
}

/// What `run` is asked for.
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

/// Runs the command in a fresh sandbox, and gives the code to exit with: the
/// command's own, or [`FROZEN_EXIT`].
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

/// The terminal handing over every key as it is typed, until this is dropped.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> PolicySpec {
        PolicySpec::load(concat!(env!("CARGO_MANIFEST_DIR"), "/policy.example.yaml").as_ref()).unwrap()
    }

    #[test]
    fn a_sandbox_is_given_placeholders_and_never_a_real_key() {
        let key = crate::config::generated_key();
        let broker = Broker::new([("SERV_API_KEY".to_owned(), key.clone())]);
        let env = sandbox_environment(&policy(), &broker, &[("DEBUG".to_owned(), "1".to_owned())]).unwrap();
        assert!(env.contains(&("SERV_API_KEY".to_owned(), PLACEHOLDER.to_owned())));
        assert!(env.contains(&("DEBUG".to_owned(), "1".to_owned())));
        let url = ("REMOTE".to_owned(), format!("https://{key}@openserv.ai"));
        let error = sandbox_environment(&policy(), &broker, &[url]).unwrap_err();
        assert!(!format!("{error:#}").contains(&key));
    }
}
