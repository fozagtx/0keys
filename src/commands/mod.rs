//! What each subcommand does, one file for each. `main.rs` only reads the
//! command line.

mod add;
mod audit;
mod init;
mod inspect;
mod proxy;
mod run;
mod service;

pub use add::{Add, add};
pub use audit::{Audit, audit};
pub use init::{Init, init};
pub use inspect::inspect;
pub use proxy::{Serve, proxy};
pub use run::{Events, FROZEN_EXIT, PLACEHOLDER, Run, run};

use crate::admin::Admin;
use crate::config::{Home, State};

/// The proxy's admin API: where `--admin` says, or where `init` put it.
fn admin_of(home: &Home, given: Option<String>, state: &State) -> anyhow::Result<Admin> {
    Ok(Admin::new(given.unwrap_or_else(|| state.admin()), home.admin_token()?))
}
