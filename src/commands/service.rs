//! The proxy's entry in `cluster.toml`: what `init` writes, and what the
//! worker hands the proxy of it.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::policy::PolicySpec;

/// What goes into the entry.
pub struct Service<'a> {
    pub at: Ipv4Addr,
    pub port: u16,
    pub image: &'a str,
    pub store: &'a str,
    pub secrets: &'a [&'a str],
    pub ca: &'a str,
    pub api: &'a str,
    pub policy: &'a PolicySpec,
}

/// What the host service reads from the file its worker names with `--config=`.
#[derive(Serialize, Deserialize)]
pub struct ServiceConfig {
    pub port: u16,
    pub policy: PolicySpec,
}

/// The `[[cluster.host_services]]` entry for `cluster.toml`. It holds no
/// secret: only where in the cluster's store each one is.
pub fn service_toml(service: &Service<'_>) -> anyhow::Result<String> {
    let mut variables = toml::Table::new();
    variables.insert("VIRTAX_API".to_owned(), service.api.into());
    variables.insert("ZEROKEYS_CA_CERT".to_owned(), service.ca.into());
    for name in service.secrets {
        let mut secret = toml::Table::new();
        secret.insert("store".to_owned(), service.store.into());
        secret.insert("name".to_owned(), (*name).into());
        variables.insert((*name).to_owned(), secret.into());
    }
    let mut entry = toml::Table::new();
    entry.insert("name".to_owned(), "zerokeys".into());
    entry.insert("at".to_owned(), service.at.to_string().into());
    entry.insert("image".to_owned(), service.image.into());
    let config = ServiceConfig { port: service.port, policy: service.policy.clone() };
    entry.insert("config".to_owned(), toml::Value::try_from(config)?);
    entry.insert("variables".to_owned(), variables.into());
    let mut cluster = toml::Table::new();
    cluster.insert("host_services".to_owned(), toml::Value::Array(vec![entry.into()]));
    let mut file = toml::Table::new();
    file.insert("cluster".to_owned(), cluster.into());
    Ok(format!("\n# The 0keys proxy, as `zerokeys init` wrote it.\n{}", toml::to_string(&file)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> PolicySpec {
        PolicySpec::load(concat!(env!("CARGO_MANIFEST_DIR"), "/policy.example.yaml").as_ref()).unwrap()
    }

    #[test]
    fn the_host_services_entry_adds_to_a_cluster_file_and_reads_back() {
        let directory = tempfile::tempdir().unwrap();
        let home = crate::config::Home::open(Some(directory.path().join("home"))).unwrap();
        let authority = home.authority_or_new().unwrap();
        let service = service_toml(&Service {
            at: Ipv4Addr::new(10, 64, 255, 200),
            port: 8080,
            image: "ghcr.io/fozagtx/0keys:latest",
            store: "zerokeys",
            secrets: &["VIRTAX_API_KEY", "GITHUB_TOKEN"],
            ca: authority.certificate_pem(),
            api: "127.0.0.1",
            policy: &policy(),
        })
        .unwrap();
        let before = "[cluster]\nat = \"127.0.0.1\"\n[cluster.worker]\n[[ingress]]\n";
        let file: toml::Table = toml::from_str(&format!("{before}{service}")).unwrap();
        let entry = &file["cluster"]["host_services"][0];
        assert_eq!(entry["at"].as_str(), Some("10.64.255.200"));
        assert_eq!(entry["variables"]["GITHUB_TOKEN"]["store"].as_str(), Some("zerokeys"));
        let config = serde_json::to_string(&entry["config"]).unwrap();
        let read: ServiceConfig = serde_json::from_str(&config).unwrap();
        assert_eq!(read.policy, policy());
    }
}
