//! The auto-freeze: one violation, one frozen machine, one forensic point.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use dashmap::DashSet;

use crate::audit::{AuditEvent, AuditLog, Kind};
use crate::identity::Registry;

/// What a freeze came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frozen {
    pub point_id: String,
    /// What did not go as it should, though the machine is held and captured.
    pub warning: Option<String>,
}

/// What can freeze a machine: Virtax, or a stand-in in tests.
#[async_trait]
pub trait Freezer: Send + Sync {
    /// Holds the machine still and takes a point of it.
    async fn freeze_and_capture(&self, machine: &str, violation: &AuditEvent) -> anyhow::Result<Frozen>;
}

const TRIES: u32 = 6;

/// Freezes each machine once, however many violations it makes.
pub struct FreezeController {
    freezer: Arc<dyn Freezer>,
    registry: Arc<Registry>,
    audit: Arc<AuditLog>,
    /// The machines a freeze has been started for.
    started: DashSet<String>,
}

impl FreezeController {
    /// Freezes through `freezer`, and tells of it in `audit`.
    pub fn new(freezer: Arc<dyn Freezer>, registry: Arc<Registry>, audit: Arc<AuditLog>) -> Self {
        Self { freezer, registry, audit, started: DashSet::new() }
    }

    /// Cuts the machine off at once, and freezes it in the background. Only
    /// the first violation of a machine starts a freeze: says whether this was it.
    pub fn trigger(self: &Arc<Self>, machine: &str, violation: AuditEvent) -> bool {
        self.registry.freeze(machine);
        if !self.started.insert(machine.to_owned()) {
            return false;
        }
        let this = Arc::clone(self);
        let machine = machine.to_owned();
        tokio::spawn(async move { this.freeze(&machine, violation).await });
        true
    }

    async fn freeze(&self, machine: &str, violation: AuditEvent) {
        let mut wait = Duration::from_millis(500);
        for attempt in 1..=TRIES {
            let (point, reason) = match self.freezer.freeze_and_capture(machine, &violation).await {
                Ok(frozen) => (Some(frozen.point_id), frozen.warning),
                Err(error) if attempt < TRIES => {
                    tracing::error!(machine, attempt, "the freeze failed and is tried again: {error:#}");
                    tokio::time::sleep(wait).await;
                    wait *= 2;
                    continue;
                }
                Err(error) => {
                    (None, Some(format!("no forensic point: {error:#}; the sandbox stays cut off")))
                }
            };
            self.audit.record(&AuditEvent {
                timestamp: Utc::now(),
                event: Kind::Freeze,
                forensic_point_id: point,
                reason,
                ..violation
            });
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use crate::identity::Registration;
    use crate::policy::Action;

    #[derive(Default)]
    struct Counting {
        calls: AtomicU32,
        fail_first: u32,
    }

    #[async_trait]
    impl Freezer for Counting {
        async fn freeze_and_capture(&self, machine: &str, _: &AuditEvent) -> anyhow::Result<Frozen> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(20)).await;
            anyhow::ensure!(call >= self.fail_first, "the control plane is away");
            Ok(Frozen { point_id: format!("pnt_{machine}"), warning: None })
        }
    }

    fn violation(machine: &str) -> AuditEvent {
        AuditEvent {
            timestamp: Utc::now(),
            machine_id: Some(machine.to_owned()),
            peer_ip: "10.64.0.5".to_owned(),
            method: "POST".to_owned(),
            host: "evil.test".to_owned(),
            path: "/".to_owned(),
            decision: Action::Freeze,
            matched_rule: "default_action".to_owned(),
            credential_injected: None,
            forensic_point_id: None,
            event: Kind::Request,
            reason: None,
        }
    }

    struct Set {
        _directory: tempfile::TempDir,
        controller: Arc<FreezeController>,
        freezer: Arc<Counting>,
        registry: Arc<Registry>,
        audit: Arc<AuditLog>,
    }

    fn set(fail_first: u32) -> Set {
        let directory = tempfile::tempdir().unwrap();
        let registry = Arc::new(Registry::open(directory.path().join("registry.json")).unwrap());
        for (machine, address) in [("mch_1", "10.64.0.5"), ("mch_2", "10.64.0.6")] {
            registry
                .register(Registration {
                    machine_id: machine.to_owned(),
                    name: String::new(),
                    peer_ip: address.parse().unwrap(),
                    policy: None,
                    frozen: false,
                    lease_ends: Default::default(),
                })
                .unwrap();
        }
        let audit = Arc::new(AuditLog::open(&directory.path().join("audit.jsonl")).unwrap());
        let freezer = Arc::new(Counting { fail_first, ..Counting::default() });
        let controller = Arc::new(FreezeController::new(freezer.clone(), registry.clone(), audit.clone()));
        Set { _directory: directory, controller, freezer, registry, audit }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn simultaneous_violations_freeze_a_machine_once() {
        let set = set(0);
        let (_, mut live) = set.audit.follow().unwrap();
        let triggers = (0..50).map(|at| {
            let controller = set.controller.clone();
            let machine = if at % 2 == 0 { "mch_1" } else { "mch_2" };
            tokio::spawn(async move { controller.trigger(machine, violation(machine)) })
        });
        let mut first = 0;
        for trigger in triggers.collect::<Vec<_>>() {
            first += u32::from(trigger.await.unwrap());
        }
        assert_eq!(first, 2);
        let mut points = vec![live.recv().await.unwrap(), live.recv().await.unwrap()]
            .into_iter()
            .map(|event| event.forensic_point_id.unwrap())
            .collect::<Vec<_>>();
        points.sort();
        assert_eq!(points, ["pnt_mch_1", "pnt_mch_2"]);
        assert_eq!(set.freezer.calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_freeze_that_fails_is_tried_again_while_the_machine_is_cut_off() {
        let set = set(2);
        let (_, mut live) = set.audit.follow().unwrap();
        set.controller.trigger("mch_1", violation("mch_1"));
        assert!(set.registry.get("mch_1").unwrap().registration.frozen);
        assert!(!set.registry.get("mch_2").unwrap().registration.frozen);
        let event = live.recv().await.unwrap();
        assert_eq!(event.forensic_point_id.as_deref(), Some("pnt_mch_1"));
        assert_eq!(set.freezer.calls.load(Ordering::SeqCst), 3);
    }
}
