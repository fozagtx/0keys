//! The credential broker: the only part that touches a secret. It holds them
//! on the host, and puts one on a request the policy has approved.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use http::header::{AUTHORIZATION, COOKIE, PROXY_AUTHORIZATION};
use http::{HeaderMap, HeaderName, HeaderValue};

use crate::policy::CredentialSpec;

/// A secret, which neither `Debug` nor `Display` ever shows.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    /// Holds a value as a secret from here on.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The value itself. Every use of it is a use to look at.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(…)")
    }
}

/// Why a credential was not added. None of these holds its value.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum BrokerError {
    #[error("the policy has no credential {0:?}")]
    Unknown(String),
    #[error("credential {name:?} is not set up on the host: {env} is missing or empty")]
    Missing { name: String, env: String },
    #[error("credential {0:?} cannot be sent in a header")]
    Unsendable(String),
}

/// The host's secrets, by the name of the variable that held each.
#[derive(Clone, Debug, Default)]
pub struct Broker {
    secrets: HashMap<String, Secret>,
}

impl Broker {
    /// Takes the secrets from this process's environment, once.
    pub fn from_env() -> Self {
        Self::new(
            std::env::vars_os()
                .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?))),
        )
    }

    /// Holds these variables, but for the empty ones.
    pub fn new(variables: impl IntoIterator<Item = (String, String)>) -> Self {
        let secrets = variables
            .into_iter()
            .map(|(name, value)| (name, value.trim().to_owned()))
            .filter(|(_, value)| !value.is_empty())
            .map(|(name, value)| (name, Secret(value)))
            .collect();
        Self { secrets }
    }

    /// The value of a host variable; none when it is missing or empty.
    pub fn secret(&self, env: &str) -> Option<&Secret> {
        self.secrets.get(env)
    }

    /// Puts the credential `name` on a request. Whatever the guest sent in
    /// its place, or as any other proof, is taken off first. On a failure the
    /// guest's own headers are as they were, and the request must not be sent.
    pub fn inject(
        &self,
        name: &str,
        specs: &BTreeMap<String, CredentialSpec>,
        headers: &mut HeaderMap,
    ) -> Result<(), BrokerError> {
        let spec = specs.get(name).ok_or_else(|| BrokerError::Unknown(name.to_owned()))?;
        let secret = self
            .secret(&spec.env)
            .ok_or_else(|| BrokerError::Missing { name: name.to_owned(), env: spec.env.clone() })?;
        let unsendable = || BrokerError::Unsendable(name.to_owned());
        let header = HeaderName::from_bytes(spec.header.as_bytes()).map_err(|_| unsendable())?;
        let mut value = HeaderValue::from_str(&format!("{}{}", spec.prefix, secret.expose()))
            .map_err(|_| unsendable())?;
        value.set_sensitive(true);

        for proof in [AUTHORIZATION, PROXY_AUTHORIZATION, COOKIE, HeaderName::from_static("x-api-key")] {
            headers.remove(proof);
        }
        for other in specs.values() {
            headers.remove(other.header.as_str());
        }
        headers.insert(header, value);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::PLACEHOLDER;
    use crate::config::generated_key;

    /// One key in a header of its own, one that is missing, and one that cannot be a header.
    fn specs() -> BTreeMap<String, CredentialSpec> {
        [("good", "x-api-key"), ("missing", "authorization"), ("broken", "authorization")]
            .map(|(name, header)| {
                let (header, prefix) = (header.to_owned(), String::new());
                (name.to_owned(), CredentialSpec { header, prefix, env: name.to_uppercase() })
            })
            .into()
    }

    fn broker(key: &str) -> Broker {
        Broker::new([
            ("GOOD".to_owned(), format!("{key}\n")),
            ("MISSING".to_owned(), String::new()),
            ("BROKEN".to_owned(), format!("{key}\n{key}")),
        ])
    }

    fn from_guest() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.append("x-api-key", HeaderValue::from_static(PLACEHOLDER));
        headers.append("x-api-key", HeaderValue::from_static(PLACEHOLDER));
        headers.insert("authorization", HeaderValue::from_static(PLACEHOLDER));
        headers.insert("accept", HeaderValue::from_static("*/*"));
        headers
    }

    #[test]
    fn the_guests_placeholders_are_replaced() {
        let key = generated_key();
        let mut headers = from_guest();
        broker(&key).inject("good", &specs(), &mut headers).unwrap();
        let all: Vec<_> = headers.get_all("x-api-key").iter().collect();
        assert_eq!(all, [key.as_str()]);
        assert!(!headers.contains_key("authorization"));
        assert_eq!(headers["accept"], "*/*");
    }

    #[test]
    fn a_missing_variable_is_a_failure_that_names_it_and_changes_nothing() {
        let mut headers = from_guest();
        let failed = broker(&generated_key()).inject("missing", &specs(), &mut headers).unwrap_err();
        assert!(failed.to_string().contains("MISSING"));
        assert_eq!(headers, from_guest());
    }

    #[test]
    fn nothing_the_broker_prints_holds_the_secret() {
        let key = generated_key();
        let broker = broker(&key);
        let mut headers = HeaderMap::new();
        broker.inject("good", &specs(), &mut headers).unwrap();
        for printed in [format!("{broker:?}"), format!("{headers:?}")] {
            assert!(!printed.contains(&key));
        }
        let failed = broker.inject("broken", &specs(), &mut headers).unwrap_err();
        assert_eq!(failed, BrokerError::Unsendable("broken".to_owned()));
        assert!(!format!("{failed} {failed:?}").contains(&key));
    }
}
