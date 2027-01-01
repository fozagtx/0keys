//! `zerokeys inspect`: why a forensic point was taken, and how to look inside.

use anyhow::Context;
use tokio_stream::StreamExt;
use virtax::{MachineId, PointId};

use super::admin_of;
use crate::audit::AuditEvent;
use crate::config::Home;
use crate::virtax_ctrl::{NET, VirtaxCtrl, boot_disk};

/// Prints the violation behind a point, and the `vx` commands that fork it.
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

/// The freeze event that names the point.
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
