//! Where 0keys keeps its files, and the local root CA it signs leaves with.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use base64::Engine;
use dashmap::DashMap;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData,
};
use rustls::ServerConfig;
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};

/// The port guests reach the proxy at. The admin API has the one after it.
pub const PROXY_PORT: u16 = 8080;
/// An address of the machines' block that Virtax then never gives a machine.
pub const SERVICE_ADDRESS: &str = "10.64.255.200";
/// The image a worker runs the proxy from.
pub const PROXY_IMAGE: &str = "ghcr.io/fozagtx/0keys:latest";

/// The cryptography of both sides of the proxy. `ring` is marked deprecated for
/// having no post-quantum key exchange; it is used all the same, as it builds
/// into a static binary with no more than a C compiler.
#[allow(deprecated)]
pub(crate) fn crypto() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// The directory of 0keys' own files: `--home`, then `ZEROKEYS_HOME`, then the
/// directory a Virtax worker gives its host service, then `~/.zerokeys`.
#[derive(Clone, Debug)]
pub struct Home(PathBuf);

impl Home {
    /// Finds the directory, and makes it for its owner alone.
    pub fn open(given: Option<PathBuf>) -> anyhow::Result<Self> {
        let set = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
        let path = given
            .or_else(|| set("ZEROKEYS_HOME"))
            .or_else(|| set("VIRTAX_DATA"))
            .or_else(|| set("HOME").map(|home| home.join(".zerokeys")))
            .context("there is no home directory: give one with --home")?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&path)
            .with_context(|| format!("cannot make {}", path.display()))?;
        Ok(Self(path))
    }

    /// A file of this name in the directory.
    pub fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// Where the audit log is.
    pub fn audit(&self) -> PathBuf {
        self.file("audit.jsonl")
    }

    /// Where the proxy keeps its sandboxes.
    pub fn registry(&self) -> PathBuf {
        self.file("registry.json")
    }

    /// What `init` made. Fails when it has not been run.
    pub fn state(&self) -> anyhow::Result<State> {
        let path = self.file("state.json");
        let text = fs::read(&path)
            .with_context(|| format!("cannot read {}: run `zerokeys init` first", path.display()))?;
        Ok(serde_json::from_slice(&text)?)
    }

    /// Keeps what `init` made.
    pub fn keep_state(&self, state: &State) -> anyhow::Result<()> {
        write_private(&self.file("state.json"), &serde_json::to_vec_pretty(state)?)
    }

    /// The token that proves the CLI to the proxy: `ZEROKEYS_ADMIN_TOKEN`, or
    /// the one kept here, made on first use.
    pub fn admin_token(&self) -> anyhow::Result<String> {
        if let Ok(token) = std::env::var("ZEROKEYS_ADMIN_TOKEN")
            && !token.trim().is_empty()
        {
            return Ok(token.trim().to_owned());
        }
        let path = self.file("admin-token");
        if let Ok(token) = fs::read_to_string(&path)
            && !token.trim().is_empty()
        {
            return Ok(token.trim().to_owned());
        }
        let mut bytes = [0u8; 32];
        crypto()
            .secure_random
            .fill(&mut bytes)
            .map_err(|_| anyhow::anyhow!("the system gives no random bytes"))?;
        let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        write_private(&path, token.as_bytes())?;
        Ok(token)
    }

    /// The CA from `ZEROKEYS_CA_CERT` and `ZEROKEYS_CA_KEY` when both are set,
    /// as they are in the host service, else from the files here.
    pub fn authority(&self) -> anyhow::Result<Authority> {
        if let (Ok(certificate), Ok(key)) =
            (std::env::var("ZEROKEYS_CA_CERT"), std::env::var("ZEROKEYS_CA_KEY"))
        {
            return Authority::from_pem(&certificate, &key);
        }
        let read = |name: &str| {
            let path = self.file(name);
            fs::read_to_string(&path)
                .with_context(|| format!("cannot read {}: run `zerokeys init` first", path.display()))
        };
        Authority::from_pem(&read("zerokeys-ca.crt")?, &read("zerokeys-ca.key")?)
    }

    /// The CA kept here, made first when there is none.
    pub fn authority_or_new(&self) -> anyhow::Result<Authority> {
        if !self.file("zerokeys-ca.key").exists() {
            let (certificate, key) = new_authority()?;
            write_private(&self.file("zerokeys-ca.key"), key.as_bytes())?;
            write_private(&self.file("zerokeys-ca.crt"), certificate.as_bytes())?;
        }
        self.authority()
    }
}

/// What `init` made, and `run` starts from.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct State {
    pub image: String,
    pub service_address: std::net::Ipv4Addr,
    pub proxy_port: u16,
    pub network: String,
    pub template_point: String,
    pub secret_store: String,
}

impl State {
    /// The URL of the proxy's admin API.
    pub fn admin(&self) -> String {
        format!("http://{}:{}", self.service_address, self.proxy_port + 1)
    }
}

/// Replaces a file, whole or not at all, that only its owner can read.
pub fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let aside = path.with_extension("new");
    let _ = fs::remove_file(&aside);
    let written = (|| {
        let mut file = fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&aside)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&aside, path)
    })();
    written.with_context(|| format!("cannot write {}", path.display()))
}

fn new_authority() -> anyhow::Result<(String, String)> {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let mut params = CertificateParams::default();
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "0keys local root CA");
    name.push(DnType::OrganizationName, "0keys");
    params.distinguished_name = name;
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let now = time_now();
    params.not_before = now - Duration::from_secs(86_400);
    params.not_after = now + Duration::from_secs(5 * 365 * 86_400);
    let certificate = params.self_signed(&key)?;
    Ok((certificate.pem(), key.serialize_pem()))
}

fn time_now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

const LEAF_LASTS: Duration = Duration::from_secs(7 * 86_400);
const LEAF_KEPT: Duration = Duration::from_secs(86_400);
const MOST_LEAVES: usize = 1024;

/// The root CA, and the TLS configuration for each host it has signed for.
pub struct Authority {
    certificate_pem: String,
    key_pem: String,
    issuer: Issuer<'static, KeyPair>,
    leaf_key: KeyPair,
    leaves: DashMap<String, (Instant, Arc<ServerConfig>)>,
}

impl Authority {
    /// Reads a CA, and refuses a key that is not the certificate's.
    pub fn from_pem(certificate: &str, key: &str) -> anyhow::Result<Self> {
        let signing = KeyPair::from_pem(key).context("the CA's key cannot be read")?;
        let public = signing.subject_public_key_info();
        let issuer =
            Issuer::from_ca_cert_pem(certificate, signing).context("the CA's certificate cannot be read")?;
        // A certificate of another key would sign leaves that no guest trusts.
        let der = pem_der(certificate)?;
        let (_, parsed) = x509_parser::parse_x509_certificate(&der)?;
        anyhow::ensure!(parsed.public_key().raw == public, "the CA's key is not its certificate's");
        Ok(Self {
            certificate_pem: certificate.to_owned(),
            key_pem: key.to_owned(),
            issuer,
            leaf_key: KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?,
            leaves: DashMap::new(),
        })
    }

    /// The certificate guests are to trust.
    pub fn certificate_pem(&self) -> &str {
        &self.certificate_pem
    }

    /// The private key. It goes into the secret store and nowhere else.
    pub fn key_pem(&self) -> &str {
        &self.key_pem
    }

    /// The configuration to answer as `host`, signed on first use.
    pub fn server_config(&self, host: &str) -> anyhow::Result<Arc<ServerConfig>> {
        if let Some(kept) = self.leaves.get(host)
            && kept.0.elapsed() < LEAF_KEPT
        {
            return Ok(kept.1.clone());
        }
        let mut params = CertificateParams::new(vec![host.to_owned()])?;
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, "0keys");
        params.distinguished_name = name;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        let now = time_now();
        params.not_before = now - Duration::from_secs(86_400);
        params.not_after = now + LEAF_LASTS;
        let leaf = params.signed_by(&self.leaf_key, &self.issuer)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key.serialize_der()));
        let provider = Arc::new(crypto());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone()], key)?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let config = Arc::new(config);
        // A guest chooses the names, so what is kept of them has an end.
        if self.leaves.len() >= MOST_LEAVES {
            self.leaves.clear();
        }
        self.leaves.insert(host.to_owned(), (Instant::now(), config.clone()));
        Ok(config)
    }
}

fn pem_der(pem: &str) -> anyhow::Result<Vec<u8>> {
    use rustls_pki_types::pem::PemObject;
    let der = rustls_pki_types::CertificateDer::from_pem_slice(pem.as_bytes())
        .map_err(|error| anyhow::anyhow!("the CA's certificate cannot be read: {error}"))?;
    Ok(der.to_vec())
}

/// A key as 0keys makes its own: new each time, and never one that is written down.
#[cfg(test)]
pub(crate) fn generated_key() -> String {
    let directory = tempfile::tempdir().unwrap();
    Home::open(Some(directory.path().join("home"))).unwrap().admin_token().unwrap()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn the_ca_is_made_once_and_kept_private() {
        let directory = tempfile::tempdir().unwrap();
        let home = Home::open(Some(directory.path().join("home"))).unwrap();
        let first = home.authority_or_new().unwrap();
        let second = home.authority_or_new().unwrap();
        assert_eq!(first.certificate_pem(), second.certificate_pem());
        let mode = fs::metadata(home.file("zerokeys-ca.key")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        first.server_config("inference-api.openserv.ai").unwrap();
        first.server_config("10.0.0.1").unwrap();
    }

    #[test]
    fn a_key_of_another_ca_is_refused() {
        let (certificate, _) = new_authority().unwrap();
        let (_, other) = new_authority().unwrap();
        assert!(Authority::from_pem(&certificate, &other).is_err());
    }
}
