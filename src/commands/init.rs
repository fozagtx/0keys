//! `zerokeys init`: the CA, the secrets, the warm template and the proxy's
//! entry for `cluster.toml`.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::Context;

use super::service::{Service, service_toml};
use crate::broker::{Broker, Secret};
use crate::config::{Home, State};
use crate::policy::Policy;
use crate::virtax_ctrl::{Template, VirtaxCtrl};

/// What `init` is asked for.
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

/// Makes all that `run` starts from, and says the one step that is left.
pub async fn init(home: &Home, asked: Init) -> anyhow::Result<()> {
    let say = |text: &str| eprintln!("zerokeys: {text}");
    let policy = Policy::load(&asked.policy)?;
    let broker = Broker::from_env();
    let api_key = broker
        .secret("VIRTAX_API_KEY")
        .context(
            "set VIRTAX_API_KEY: virtax-install saved it in .virtax-state/api-key, next to cluster.toml",
        )?
        .clone();
    let service_api = asked
        .service_api
        .or_else(|| std::env::var("VIRTAX_API").ok())
        .context("set VIRTAX_API to the server's IP address")?;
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
