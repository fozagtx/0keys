//! 0keys: a credential-free sandbox for AI coding agents on Virtax microVMs.
//!
//! The agent runs in a microVM whose only way out is the `zerokeys` proxy, a
//! Virtax host service on the VM's own worker. The proxy knows which machine
//! is calling, judges every request against a policy, adds credentials the VM
//! never sees, and freezes a machine that breaks the policy.
#![forbid(unsafe_code)]

pub mod admin;
pub mod audit;
pub mod broker;
pub mod commands;
pub mod config;
pub mod freeze;
pub mod identity;
pub mod policy;
pub mod proxy;
pub mod virtax_ctrl;
