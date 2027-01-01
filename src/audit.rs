//! The audit trail: one JSON object per line on disk, the same events live,
//! and how a terminal shows them.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use anyhow::Context;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize, Serializer};
use tokio::sync::broadcast;

use crate::policy::Action;

/// The longest host or path that is kept, so that a guest cannot fill the log.
const LONGEST: usize = 2048;

/// What an event tells of.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A request and what was decided of it.
    #[default]
    Request,
    /// The freeze a request caused: captured, or why it could not be.
    Freeze,
}

/// One line of the audit log. Its fields are in the order they are written in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    #[serde(serialize_with = "seconds")]
    pub timestamp: DateTime<Utc>,
    /// None when the caller is no machine the proxy knows.
    pub machine_id: Option<String>,
    pub peer_ip: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub decision: Action,
    pub matched_rule: String,
    /// The credential's name in the policy, never its value.
    pub credential_injected: Option<String>,
    pub forensic_point_id: Option<String>,
    #[serde(default)]
    pub event: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn seconds<S: Serializer>(at: &DateTime<Utc>, to: S) -> Result<S::Ok, S::Error> {
    to.serialize_str(&at.to_rfc3339_opts(SecondsFormat::Secs, true))
}

/// Cut to what is kept, at a character.
pub fn kept(text: &str) -> String {
    text.chars().take(LONGEST).collect()
}

struct Inner {
    file: File,
    length: u64,
}

/// The log: a file that only grows, and those who follow it.
pub struct AuditLog {
    path: PathBuf,
    inner: Mutex<Inner>,
    live: broadcast::Sender<AuditEvent>,
}

impl AuditLog {
    /// Opens the log to add to it, and makes it when it is not there.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
            .with_context(|| format!("cannot open the audit log {}", path.display()))?;
        let length = file.metadata()?.len();
        Ok(Self {
            path: path.to_owned(),
            inner: Mutex::new(Inner { file, length }),
            live: broadcast::channel(1024).0,
        })
    }

    /// Writes the event, then tells it to whoever follows. An event that
    /// cannot be written is an error to shout about, and is still told.
    pub fn record(&self, event: &AuditEvent) {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match serde_json::to_vec(event) {
            Ok(mut line) => {
                line.push(b'\n');
                match inner.file.write_all(&line) {
                    Ok(()) => inner.length += line.len() as u64,
                    Err(error) => tracing::error!(%error, "an audit event could not be written"),
                }
            }
            Err(error) => tracing::error!(%error, "an audit event could not be encoded"),
        }
        let _ = self.live.send(event.clone());
    }

    /// The events so far and those from now on, with none lost or given twice
    /// between the two.
    pub fn follow(&self) -> anyhow::Result<(Vec<AuditEvent>, broadcast::Receiver<AuditEvent>)> {
        let (length, live) = {
            let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            (inner.length, self.live.subscribe())
        };
        let so_far = File::open(&self.path)?.take(length);
        Ok((read(so_far), live))
    }
}

/// Every event of a log. A line that is no event, such as one cut short by a
/// power loss, is passed over.
pub fn read(from: impl Read) -> Vec<AuditEvent> {
    BufReader::new(from)
        .lines()
        .map_while(Result::ok)
        .filter_map(|line| serde_json::from_str(&line).ok())
        .collect()
}

/// What a guest chose, such as a path, must not move the operator's cursor.
fn plain(text: &str) -> String {
    text.chars()
        .flat_map(|c| {
            let shown: Vec<char> = if c.is_control() { c.escape_default().collect() } else { vec![c] };
            shown
        })
        .collect()
}

/// One line for a terminal.
pub fn line(event: &AuditEvent, colour: bool) -> String {
    let (word, code) = match (event.event, event.decision) {
        (Kind::Freeze, _) => ("FROZEN", "1;97;41"),
        (_, Action::Allow) => ("ALLOW ", "32"),
        (_, Action::Deny) => ("DENY  ", "33"),
        (_, Action::Freeze) => ("FREEZE", "1;31"),
    };
    let word = if colour { format!("\x1b[{code}m{word}\x1b[0m") } else { word.to_owned() };
    let machine = event.machine_id.as_deref().unwrap_or("unknown");
    let mut line = format!(
        "{} {word} {} {} {}{} rule={}",
        event.timestamp.format("%H:%M:%S"),
        plain(machine),
        plain(&event.method),
        plain(&event.host),
        plain(&event.path),
        plain(&event.matched_rule),
    );
    if let Some(name) = &event.credential_injected {
        line.push_str(&format!(" credential={}", plain(name)));
    }
    if let Some(point) = &event.forensic_point_id {
        line.push_str(&format!(" point={}", plain(point)));
    }
    if let Some(reason) = &event.reason {
        line.push_str(&format!(" ({})", plain(reason)));
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> AuditEvent {
        AuditEvent {
            timestamp: "2027-01-01T02:00:00.123Z".parse().unwrap(),
            machine_id: Some("mch_1".to_owned()),
            peer_ip: "10.64.0.5".to_owned(),
            method: "POST".to_owned(),
            host: "evil.example.com".to_owned(),
            path: "/exfil".to_owned(),
            decision: Action::Freeze,
            matched_rule: "default_action".to_owned(),
            credential_injected: None,
            forensic_point_id: None,
            event: Kind::Request,
            reason: None,
        }
    }

    #[test]
    fn an_event_is_written_as_the_format_says() {
        let value = serde_json::to_value(event()).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "timestamp": "2027-01-01T02:00:00Z",
                "machine_id": "mch_1",
                "peer_ip": "10.64.0.5",
                "method": "POST",
                "host": "evil.example.com",
                "path": "/exfil",
                "decision": "freeze",
                "matched_rule": "default_action",
                "credential_injected": null,
                "forensic_point_id": null,
                "event": "request",
            })
        );
    }

    #[test]
    fn what_was_written_and_what_is_told_meet_without_a_gap() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("audit.jsonl");
        AuditLog::open(&path).unwrap().record(&event());
        let log = AuditLog::open(&path).unwrap();
        log.record(&event());
        let (so_far, mut live) = log.follow().unwrap();
        assert_eq!(so_far.len(), 2);
        assert!(live.try_recv().is_err());
        log.record(&event());
        assert!(live.try_recv().is_ok());
    }

    #[test]
    fn a_guests_path_cannot_write_to_the_terminal() {
        let mut hostile = event();
        hostile.path = "/\x1b[2J\r\nALLOW".to_owned();
        let shown = line(&hostile, false);
        assert!(!shown.contains(['\x1b', '\r', '\n']), "{shown}");
    }
}
