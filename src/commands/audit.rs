//! `zerokeys audit`: shows the audit log, from the proxy or from a file.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;

use anyhow::{Context, bail};
use tokio_stream::StreamExt;

use super::admin_of;
use crate::audit::{self, AuditEvent};
use crate::config::Home;

/// What `audit` is asked for.
pub struct Audit {
    pub machine: Option<String>,
    pub follow: bool,
    pub json: bool,
    pub admin: Option<String>,
    /// A log to read in place of the proxy's answer.
    pub file: Option<PathBuf>,
}

/// Prints the events so far, and with `follow` those to come.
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
