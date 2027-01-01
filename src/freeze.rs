//! The auto-freeze: one violation, one frozen machine, one forensic point.
//!
//! The gateway cuts a machine off in the registry, which says who was first,
//! and sends that first violation here. Pausing and capturing take their time
//! and hold up no request.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use tokio::sync::mpsc::UnboundedReceiver;

use crate::audit::{AuditEvent, AuditLog, Kind};
use crate::virtax_ctrl::VirtaxCtrl;

/// What a freeze came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frozen {
    pub point_id: String,
    /// What did not go as it should, though the machine is held and captured.
    pub warning: Option<String>,
}

const TRIES: u32 = 6;

/// Freezes the machine of each violation that arrives, until the gateway ends.
pub async fn serve(mut violations: UnboundedReceiver<AuditEvent>, virtax: VirtaxCtrl, audit: Arc<AuditLog>) {
    while let Some(violation) = violations.recv().await {
        tokio::spawn(freeze(virtax.clone(), Arc::clone(&audit), violation));
    }
}

async fn freeze(virtax: VirtaxCtrl, audit: Arc<AuditLog>, violation: AuditEvent) {
    let machine = violation.machine_id.clone().unwrap_or_default();
    let mut wait = Duration::from_millis(500);
    for attempt in 1..=TRIES {
        let (point, reason) = match virtax.freeze_and_capture(&machine, &violation).await {
            Ok(frozen) => (Some(frozen.point_id), frozen.warning),
            Err(error) if attempt < TRIES => {
                tracing::error!(machine, attempt, "the freeze failed and is tried again: {error:#}");
                tokio::time::sleep(wait).await;
                wait *= 2;
                continue;
            }
            Err(error) => (None, Some(format!("no forensic point: {error:#}; the sandbox stays cut off"))),
        };
        audit.record(&AuditEvent {
            timestamp: Utc::now(),
            event: Kind::Freeze,
            forensic_point_id: point,
            reason,
            ..violation
        });
        return;
    }
}
