//! The gateway as it runs, with real curls calling through it. Nothing stands
//! in for Virtax here: what needs a cluster is shown by `scripts/demo.sh`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};
use zerokeys::audit::{self, AuditEvent, AuditLog};
use zerokeys::broker::Broker;
use zerokeys::config::Home;
use zerokeys::identity::{LEASE, Registration, Registry, Resolver};
use zerokeys::policy::{Action, Policy};
use zerokeys::proxy::{FROZEN_BODY, Parts, Proxy};

const AGENT: &str = "127.0.0.2";
/// There is no VM here, so the sandbox's address is its id too.
const MACHINE: &str = AGENT;

struct Gateway {
    directory: tempfile::TempDir,
    at: SocketAddr,
    registry: Arc<Registry>,
    violations: UnboundedReceiver<AuditEvent>,
}

/// What a curl said.
struct Said {
    status: String,
    body: String,
    err: String,
}

impl Gateway {
    /// Serves the policy, with the one sandbox registered at [`AGENT`].
    async fn start(policy: Policy, lease: Duration) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let home = Home::open(Some(directory.path().join("home"))).unwrap();
        let mut registry = Registry::open(home.registry()).unwrap();
        registry.lease = lease;
        let registry = Arc::new(registry);
        registry
            .register(Registration {
                machine_id: MACHINE.to_owned(),
                name: String::new(),
                peer_ip: AGENT.parse().unwrap(),
                policy: None,
                frozen: false,
                lease_ends: Default::default(),
            })
            .unwrap();
        let authority = home.authority_or_new().unwrap();
        std::fs::write(directory.path().join("ca.crt"), authority.certificate_pem()).unwrap();
        let (sender, violations) = unbounded_channel();
        let proxy = Proxy::new(Parts {
            policy,
            broker: Broker::from_env(),
            authority,
            registry: Arc::clone(&registry),
            resolver: Resolver::Registry,
            audit: Arc::new(AuditLog::open(&home.audit()).unwrap()),
            violations: sender,
        })
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(proxy.serve(listener));
        Self { directory, at, registry, violations }
    }

    async fn example() -> Self {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("policy.example.yaml");
        Self::start(Policy::load(&path).unwrap(), LEASE).await
    }

    /// Calls through the gateway from this address, trusting its CA alone.
    async fn curl(&self, from: &str, arguments: &[&str]) -> Said {
        let output = Command::new("curl")
            .args(["-sS", "--max-time", "20", "--noproxy", "", "--interface", from])
            .args(["--proxy", &format!("http://{}", self.at), "-w", "\n%{http_connect} %{http_code}"])
            .arg("--cacert")
            .arg(self.directory.path().join("ca.crt"))
            .args(arguments)
            .output()
            .await
            .unwrap();
        let out = String::from_utf8(output.stdout).unwrap();
        let (body, status) = out.rsplit_once('\n').unwrap();
        let err = String::from_utf8_lossy(&output.stderr).into_owned();
        Said { status: status.to_owned(), body: body.to_owned(), err }
    }

    fn log(&self) -> Vec<AuditEvent> {
        let home = Home::open(Some(self.directory.path().join("home"))).unwrap();
        audit::read(std::fs::File::open(home.audit()).unwrap())
    }
}

/// OpenServ answers a wrong key with 401, so a 200 shows that the real one was
/// put in the placeholder's place.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "calls the real OpenServ API: needs the internet and SERV_API_KEY"]
async fn openserv_takes_the_key_that_the_agent_never_had() {
    let token = std::env::var("SERV_API_KEY").expect("set SERV_API_KEY");
    let gateway = Gateway::example().await;
    let placeholder = "Authorization: Bearer zerokeys-placeholder";
    let said =
        gateway.curl(AGENT, &["-i", "-H", placeholder, "https://inference-api.openserv.ai/v1/models"]).await;
    assert!(!said.body.contains(&token), "the key is in the answer");
    let log = gateway.log();
    assert_eq!(said.status, "200 200", "{}\n{}\n{log:?}", said.err, said.body);
    assert!(said.body.contains("\"modelId\""));

    let [event] = log.as_slice() else { panic!("one request, one event: {log:?}") };
    assert_eq!(event.decision, Action::Allow);
    assert_eq!(event.credential_injected.as_deref(), Some("openserv"));
    assert!(!serde_json::to_string(event).unwrap().contains(&token), "the key is in the log");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_violation_cuts_the_sandbox_off_and_is_sent_to_be_frozen_once() {
    let mut gateway = Gateway::example().await;
    let steal = ["https://example.com/steal?data=1"];
    let plain = ["http://example.com/steal"];
    let (first, second, third) =
        tokio::join!(gateway.curl(AGENT, &steal), gateway.curl(AGENT, &steal), gateway.curl(AGENT, &plain));
    for said in [&first, &second, &third] {
        assert!(said.status.contains("403"), "{} {}", said.status, said.err);
    }
    assert!([first, second, third].iter().any(|said| said.body == FROZEN_BODY));

    // What the policy allows is refused too from here on.
    let after = gateway.curl(AGENT, &["https://inference-api.openserv.ai/v1/models"]).await;
    assert_eq!(after.status, "403 000");
    assert_eq!(gateway.log().last().unwrap().matched_rule, "machine_frozen");

    let violation = gateway.violations.recv().await.unwrap();
    assert_eq!((violation.machine_id.as_deref(), violation.host.as_str()), (Some(MACHINE), "example.com"));
    assert!(gateway.violations.try_recv().is_err(), "only the first is sent on");
    assert!(!gateway.registry.renew(MACHINE), "a frozen identity cannot be renewed");
    assert!(!format!("{:?}", gateway.log()).contains("data=1"), "the query is not logged");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_denied_request_is_refused_and_freezes_nothing() {
    let mut gateway = Gateway::example().await;
    let said = gateway.curl(AGENT, &["https://inference-api.openserv.ai/v1/files"]).await;
    assert_eq!(said.status, "200 403", "{}", said.err);
    assert!(said.body.contains("deny-openserv-other"));
    assert!(gateway.violations.try_recv().is_err());
    assert!(!gateway.registry.get(MACHINE).unwrap().registration.frozen);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_header_cannot_differ_from_the_tunnel() {
    let gateway = Gateway::example().await;
    let said = gateway
        .curl(AGENT, &["-H", "Host: example.com", "https://inference-api.openserv.ai/v1/models"])
        .await;
    assert!(said.status.starts_with("200 4"), "{} {}", said.status, said.err);
    assert!(gateway.log().iter().all(|event| event.decision != Action::Allow));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_allowed_name_that_leads_inside_is_refused() {
    let policy = "version: 1\ndefault_action: deny\nrules:\n  - name: inside\n    host: localhost\n    \
                  methods: [GET]\n    paths: [\"/*\"]\n    action: allow\n";
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("policy.yaml");
    std::fs::write(&path, policy).unwrap();
    let gateway = Gateway::start(Policy::load(&path).unwrap(), LEASE).await;
    let said = gateway.curl(AGENT, &["https://localhost/"]).await;
    assert_eq!(said.status, "200 403", "{}", said.err);
    assert_eq!(gateway.log().last().unwrap().decision, Action::Deny);
}

#[tokio::test(flavor = "multi_thread")]
async fn who_is_no_registered_sandbox_gets_nothing() {
    let gateway = Gateway::example().await;
    let said = gateway.curl("127.0.0.3", &["https://inference-api.openserv.ai/v1/models"]).await;
    assert_eq!(said.status, "403 000");
    assert_eq!(gateway.log().last().unwrap().matched_rule, "unregistered_peer");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_identity_holds_while_it_is_renewed_and_no_longer() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("policy.example.yaml");
    let gateway = Gateway::start(Policy::load(&path).unwrap(), Duration::from_secs(2)).await;
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(gateway.registry.renew(MACHINE));
    }
    let denied = ["https://inference-api.openserv.ai/v1/files"];
    assert_eq!(gateway.curl(AGENT, &denied).await.status, "200 403", "known, and held to the policy");
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(gateway.curl(AGENT, &denied).await.status, "403 000", "no longer known");
    assert_eq!(gateway.log().last().unwrap().matched_rule, "identity_expired");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_audit_log_says_what_was_asked_and_goes_on_after_a_restart() {
    let gateway = Gateway::example().await;
    gateway.curl(AGENT, &["-X", "POST", "https://inference-api.openserv.ai/v1/files?limit=1"]).await;
    let home = Home::open(Some(gateway.directory.path().join("home"))).unwrap();
    let text = std::fs::read_to_string(home.audit()).unwrap();
    let mut written: serde_json::Value = serde_json::from_str(text.trim_end()).unwrap();
    let fields = written.as_object_mut().unwrap();
    let timestamp = fields.remove("timestamp").unwrap();
    assert!(timestamp.as_str().unwrap().ends_with('Z'));
    fields.remove("reason");
    assert_eq!(
        written,
        serde_json::json!({
            "machine_id": MACHINE,
            "peer_ip": AGENT,
            "method": "POST",
            "host": "inference-api.openserv.ai",
            "path": "/v1/files",
            "decision": "deny",
            "matched_rule": "deny-openserv-other",
            "credential_injected": null,
            "forensic_point_id": null,
            "event": "request",
        })
    );

    // Opened again, it gives what was there, and then what is new, without a gap.
    let event = gateway.log().remove(0);
    let log = AuditLog::open(&home.audit()).unwrap();
    let (so_far, mut live) = log.follow().unwrap();
    assert_eq!(so_far, std::slice::from_ref(&event));
    assert!(live.try_recv().is_err());
    log.record(&event);
    assert_eq!(live.try_recv().unwrap(), event);

    // A path with control characters cannot write to the reader's terminal.
    let shown = audit::line(&AuditEvent { path: "/\x1b[2J\r\n".to_owned(), ..event }, false);
    assert!(!shown.contains(['\x1b', '\r', '\n']), "{shown}");
}
