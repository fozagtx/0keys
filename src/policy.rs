//! `policy.yaml`: its schema, its compiler and the L7 request evaluator.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use anyhow::{Context, bail};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};

/// The `matched_rule` of a request that no rule matched.
pub const DEFAULT_RULE: &str = "default_action";

/// What is done with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Deny,
    Freeze,
}

/// How a credential is put on a request. Only the *name* of the host variable
/// is here: a policy never holds a secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialSpec {
    pub header: String,
    #[serde(default)]
    pub prefix: String,
    pub env: String,
}

/// One rule of `policy.yaml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub name: String,
    /// An exact host, `*.example.com` (any depth, not the apex), or `*`.
    pub host: String,
    /// HTTP methods, or `*`.
    pub methods: Vec<String>,
    /// Globs over the whole path; `*` crosses `/`.
    pub paths: Vec<String>,
    /// The ports the rule is about; the scheme's own port when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inject_credential: Option<String>,
    /// Lets the rule reach private and loopback addresses, which are refused
    /// otherwise: the proxy stands on the host, where those are the cluster's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_private: bool,
    pub action: Action,
}

/// `policy.yaml` as it is written. [`Policy`] is what judges by it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicySpec {
    pub version: u32,
    pub default_action: Action,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub credentials: BTreeMap<String, CredentialSpec>,
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
}

impl PolicySpec {
    /// Reads a policy from YAML. A field it does not know is an error.
    pub fn from_yaml(text: &str) -> anyhow::Result<Self> {
        serde_yaml_ng::from_str(text).context("the policy is not valid")
    }

    /// Reads a policy from a file.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read the policy {}", path.display()))?;
        Self::from_yaml(&text).with_context(|| format!("in {}", path.display()))
    }
}

#[derive(Clone, Debug)]
enum HostPattern {
    Any,
    Exact(String),
    /// Holds the suffix with its leading dot.
    Below(String),
}

impl HostPattern {
    fn parse(pattern: &str) -> anyhow::Result<Self> {
        let pattern = normal_host(pattern);
        if pattern == "*" {
            return Ok(Self::Any);
        }
        let (below, name) = match pattern.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, pattern.as_str()),
        };
        if name.is_empty() || name.contains(['*', '/', ' ', '@']) {
            bail!("{pattern:?} is not a host: give a name, `*.name` or `*`");
        }
        if name.contains(':') && name.parse::<std::net::Ipv6Addr>().is_err() {
            bail!("{pattern:?} has a port: give it in `ports`");
        }
        Ok(if below { Self::Below(format!(".{name}")) } else { Self::Exact(name.to_owned()) })
    }

    fn matches(&self, host: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(name) => host == name,
            Self::Below(suffix) => host.len() > suffix.len() && host.ends_with(suffix),
        }
    }
}

#[derive(Clone, Debug)]
struct Rule {
    name: String,
    host: HostPattern,
    methods: HashSet<String>,
    any_method: bool,
    paths: GlobSet,
    ports: Vec<u16>,
    inject: Option<String>,
    allow_private: bool,
    action: Action,
}

/// How a request is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    /// The port a URL of it leads to when it names none.
    pub fn port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }

    /// The word a URL starts with.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

/// What a request is judged by.
#[derive(Clone, Copy, Debug)]
pub struct Asked<'a> {
    pub scheme: Scheme,
    pub host: &'a str,
    pub port: u16,
    pub method: &'a str,
    /// The path alone, without its query, as the guest sent it.
    pub path: &'a str,
}

/// A policy ready to judge by: checked, with its globs compiled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub action: Action,
    pub matched_rule: String,
    pub inject: Option<String>,
    pub allow_private: bool,
    /// Said only when the verdict is not simply what the rule says.
    pub reason: Option<String>,
}

/// A policy that has been checked and compiled.
#[derive(Clone, Debug)]
pub struct Policy {
    spec: PolicySpec,
    rules: Vec<Rule>,
}

impl Policy {
    /// Checks a policy and makes it ready. What could not hold is refused here.
    pub fn compile(spec: PolicySpec) -> anyhow::Result<Self> {
        if spec.version != 1 {
            bail!("policy version {} is not known: use 1", spec.version);
        }
        for (name, credential) in &spec.credentials {
            http::HeaderName::from_bytes(credential.header.as_bytes())
                .with_context(|| format!("credential {name}: {:?} is no header", credential.header))?;
            http::HeaderValue::from_str(&credential.prefix)
                .with_context(|| format!("credential {name}: its prefix cannot be in a header"))?;
            // A policy comes with `run` too, and must not be a way to send
            // the gateway's own keys to a host it names.
            if credential.env.is_empty()
                || credential.env.starts_with("ZEROKEYS_")
                || credential.env.starts_with("VIRTAX_")
            {
                bail!("credential {name}: {:?} cannot be used as a credential", credential.env);
            }
        }
        let mut names = HashSet::new();
        let mut rules = Vec::with_capacity(spec.rules.len());
        for rule in &spec.rules {
            if !names.insert(rule.name.as_str()) {
                bail!("two rules are named {:?}", rule.name);
            }
            rules.push(compile_rule(rule, &spec).with_context(|| format!("rule {:?}", rule.name))?);
        }
        Ok(Self { spec, rules })
    }

    /// Reads and checks a policy file.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        Self::compile(PolicySpec::load(path)?).with_context(|| format!("in {}", path.display()))
    }

    /// The policy as it was written.
    pub fn spec(&self) -> &PolicySpec {
        &self.spec
    }

    /// Whether a rule is about this host, and not simply about every host.
    pub fn names(&self, host: &str) -> bool {
        let host = normal_host(host);
        self.rules.iter().any(|rule| !matches!(rule.host, HostPattern::Any) && rule.host.matches(&host))
    }

    /// The first rule that matches decides; `default_action` when none does.
    pub fn evaluate(&self, asked: Asked<'_>) -> Verdict {
        let host = normal_host(asked.host);
        let Some(decoded) = decoded_path(asked.path) else {
            return self.violation("malformed_path", "the path could be read in more than one way");
        };
        let raw = self.first(&host, asked, asked.path);
        // A server may decode the path before it routes it. If that would be
        // another rule's request, there is no telling which one it is.
        if decoded != asked.path && self.first(&host, asked, &decoded) != raw {
            return self.violation("ambiguous_path", "the path and its decoded form match different rules");
        }
        let Some(rule) = raw.map(|at| &self.rules[at]) else {
            return Verdict {
                action: self.spec.default_action,
                matched_rule: DEFAULT_RULE.to_owned(),
                inject: None,
                allow_private: false,
                reason: None,
            };
        };
        if rule.inject.is_some() && asked.scheme == Scheme::Http {
            return Verdict {
                action: Action::Deny,
                matched_rule: rule.name.clone(),
                inject: None,
                allow_private: false,
                reason: Some("a credential is only ever sent over https".to_owned()),
            };
        }
        Verdict {
            action: rule.action,
            matched_rule: rule.name.clone(),
            inject: rule.inject.clone(),
            allow_private: rule.allow_private,
            reason: None,
        }
    }

    /// The verdict on a request no rule can be held against, such as one that
    /// hides where it goes: never allowed, and a freeze where the default is.
    pub fn violation(&self, rule: &str, reason: &str) -> Verdict {
        Verdict {
            action: match self.spec.default_action {
                Action::Freeze => Action::Freeze,
                Action::Allow | Action::Deny => Action::Deny,
            },
            matched_rule: rule.to_owned(),
            inject: None,
            allow_private: false,
            reason: Some(reason.to_owned()),
        }
    }

    fn first(&self, host: &str, asked: Asked<'_>, path: &str) -> Option<usize> {
        self.rules.iter().position(|rule| {
            rule.host.matches(host)
                && (rule.any_method || rule.methods.contains(asked.method))
                && if rule.ports.is_empty() {
                    asked.port == asked.scheme.port()
                } else {
                    rule.ports.contains(&asked.port)
                }
                && rule.paths.is_match(path)
        })
    }
}

fn compile_rule(rule: &RuleSpec, spec: &PolicySpec) -> anyhow::Result<Rule> {
    if rule.name.is_empty() || rule.name == DEFAULT_RULE {
        bail!("a rule needs a name of its own");
    }
    if rule.methods.is_empty() || rule.paths.is_empty() {
        bail!("a rule needs at least one method and one path");
    }
    let host = HostPattern::parse(&rule.host)?;
    if let Some(credential) = &rule.inject_credential {
        if !spec.credentials.contains_key(credential) {
            bail!("there is no credential {credential:?}");
        }
        if rule.action != Action::Allow {
            bail!("only a rule that allows can inject a credential");
        }
        if matches!(host, HostPattern::Any) {
            bail!("a credential cannot be injected for every host");
        }
    }
    let mut paths = GlobSetBuilder::new();
    for path in &rule.paths {
        if !path.starts_with('/') {
            bail!("the path {path:?} does not start with `/`");
        }
        paths.add(GlobBuilder::new(path).literal_separator(false).backslash_escape(false).build()?);
    }
    Ok(Rule {
        name: rule.name.clone(),
        host,
        any_method: rule.methods.iter().any(|method| method == "*"),
        methods: rule.methods.iter().map(|m| m.to_ascii_uppercase()).collect(),
        paths: paths.build()?,
        ports: rule.ports.clone(),
        inject: rule.inject_credential.clone(),
        allow_private: rule.allow_private,
        action: rule.action,
    })
}

/// A host as it is compared: lower case, without the root's dot or brackets.
pub fn normal_host(host: &str) -> String {
    let host = host.strip_suffix('.').unwrap_or(host);
    let host = host.strip_prefix('[').and_then(|inner| inner.strip_suffix(']')).unwrap_or(host);
    host.to_ascii_lowercase()
}

/// The path decoded once; none when servers could disagree on what it names:
/// dot segments, empty segments, backslashes, control characters, text that is
/// not UTF-8, or separators and dots that are encoded twice.
fn decoded_path(path: &str) -> Option<String> {
    let decoded = percent_decode_str(path).decode_utf8().ok()?;
    if !decoded.starts_with('/') || decoded.contains(|c: char| c == '\\' || c.is_control()) {
        return None;
    }
    let again = decoded.to_ascii_lowercase();
    if ["%2e", "%2f", "%5c", "%25"].iter().any(|hidden| again.contains(hidden)) {
        return None;
    }
    let last = decoded.split('/').count() - 1;
    for (at, segment) in decoded.split('/').enumerate() {
        // Some servers take `..;x` for `..`.
        let name = segment.split(';').next().unwrap_or_default();
        if matches!(name, "." | "..") || (segment.is_empty() && at != 0 && at != last) {
            return None;
        }
    }
    Some(decoded.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(default: &str) -> Policy {
        let text = format!(
            r#"
version: 1
default_action: {default}
credentials:
  openserv: {{ header: Authorization, prefix: "Bearer ", env: SERV_API_KEY }}
rules:
  - {{ name: messages, host: inference-api.openserv.ai, methods: [POST], paths: [/v1/messages], action: allow }}
  - {{ name: read, host: inference-api.openserv.ai, methods: [GET], paths: ["/v1/*", /models], inject_credential: openserv, action: allow }}
  - {{ name: no-delete, host: inference-api.openserv.ai, methods: [DELETE], paths: ["/*"], action: freeze }}
  - {{ name: wikipedia, host: "*.wikipedia.org", methods: ["*"], paths: ["/*"], action: allow }}
  - {{ name: odd-port, host: cloudflare.com, ports: [8443], methods: [get], paths: ["/*"], action: allow }}
"#
        );
        Policy::compile(PolicySpec::from_yaml(&text).unwrap()).unwrap()
    }

    fn ask(policy: &Policy, method: &str, url: &str) -> (Action, String) {
        let uri: http::Uri = url.parse().unwrap();
        let scheme = if uri.scheme_str() == Some("http") { Scheme::Http } else { Scheme::Https };
        let verdict = policy.evaluate(Asked {
            scheme,
            host: uri.host().unwrap(),
            port: uri.port_u16().unwrap_or(scheme.port()),
            method,
            path: uri.path(),
        });
        (verdict.action, verdict.matched_rule)
    }

    #[test]
    fn an_exact_host_matches_in_any_case_and_nothing_else() {
        let policy = policy("deny");
        let allowed = (Action::Allow, "messages".to_owned());
        assert_eq!(ask(&policy, "POST", "https://inference-api.openserv.ai/v1/messages"), allowed);
        assert_eq!(ask(&policy, "POST", "https://Inference-API.openserv.ai./v1/messages"), allowed);
        for other in ["inference-api.openserv.ai.example.com", "xinference-api.openserv.ai", "openserv.ai"] {
            let url = format!("https://{other}/v1/messages");
            assert_eq!(ask(&policy, "POST", &url), (Action::Deny, DEFAULT_RULE.to_owned()));
        }
    }

    #[test]
    fn a_wildcard_matches_below_the_name_and_not_the_name() {
        let policy = policy("deny");
        assert_eq!(ask(&policy, "GET", "https://en.wikipedia.org/a").0, Action::Allow);
        assert_eq!(ask(&policy, "GET", "https://en.m.wikipedia.org/a").0, Action::Allow);
        assert_eq!(ask(&policy, "GET", "https://wikipedia.org/a").0, Action::Deny);
        assert_eq!(ask(&policy, "GET", "https://xwikipedia.org/a").0, Action::Deny);
    }

    #[test]
    fn methods_and_paths_choose_the_first_rule_that_matches() {
        let policy = policy("deny");
        assert_eq!(ask(&policy, "GET", "https://inference-api.openserv.ai/v1/models/issues").1, "read");
        assert_eq!(ask(&policy, "GET", "https://inference-api.openserv.ai/models").1, "read");
        assert_eq!(ask(&policy, "GET", "https://inference-api.openserv.ai/modelsx").1, DEFAULT_RULE);
        assert_eq!(
            ask(&policy, "DELETE", "https://inference-api.openserv.ai/v1/models"),
            (Action::Freeze, "no-delete".to_owned())
        );
        assert_eq!(ask(&policy, "POST", "https://inference-api.openserv.ai/v1/models").1, DEFAULT_RULE);
    }

    #[test]
    fn the_default_action_decides_what_no_rule_matches() {
        for (word, action) in [("allow", Action::Allow), ("deny", Action::Deny), ("freeze", Action::Freeze)] {
            let asked = ask(&policy(word), "POST", "https://example.com/steal");
            assert_eq!(asked, (action, DEFAULT_RULE.to_owned()));
        }
    }

    #[test]
    fn a_path_that_hides_where_it_goes_is_never_allowed() {
        let frozen = policy("freeze");
        let open = policy("allow");
        for path in [
            "/v1/../admin",
            "/v1/%2e%2e/admin",
            "/v1/..%2fadmin",
            "/v1//x",
            "/v1/%252e%252e/x",
            "/v1/..;/x",
            "/v1/a%5cb",
            "/v1/%00",
        ] {
            let url = format!("https://inference-api.openserv.ai{path}");
            assert_eq!(ask(&frozen, "GET", &url), (Action::Freeze, "malformed_path".to_owned()), "{path}");
            assert_eq!(ask(&open, "GET", &url).0, Action::Deny, "{path}");
        }
        // `/%6dodels` is `/models` to a server that decodes, and no rule's to one that does not.
        assert_eq!(ask(&frozen, "GET", "https://inference-api.openserv.ai/%6dodels").1, "ambiguous_path");
        // An encoded slash that changes no verdict is fine: branch names and npm scopes have them.
        assert_eq!(
            ask(&frozen, "GET", "https://inference-api.openserv.ai/v1/models/git/heads%2Fx").0,
            Action::Allow
        );
    }

    #[test]
    fn ports_are_the_schemes_own_unless_said() {
        let policy = policy("deny");
        assert_eq!(
            ask(&policy, "POST", "https://inference-api.openserv.ai:8443/v1/messages").0,
            Action::Deny
        );
        assert_eq!(ask(&policy, "GET", "https://cloudflare.com:8443/").0, Action::Allow);
        assert_eq!(ask(&policy, "GET", "https://cloudflare.com/").0, Action::Deny);
    }

    #[test]
    fn a_credential_is_not_injected_over_http() {
        let asked = ask(&policy("allow"), "GET", "http://inference-api.openserv.ai/models");
        assert_eq!(asked, (Action::Deny, "read".to_owned()));
    }

    #[test]
    fn a_policy_that_cannot_hold_is_refused() {
        let wrong = |body: &str| {
            let text = format!("version: 1\ndefault_action: deny\n{body}");
            PolicySpec::from_yaml(&text).and_then(Policy::compile).unwrap_err()
        };
        let rule = |rest: &str| format!("rules: [{{ name: a, methods: [GET], paths: [/], {rest} }}]");
        wrong(&rule("host: example.com, action: allow, inject_credential: none"));
        wrong(&rule("host: 'api.*.com', action: allow"));
        wrong(&rule("host: 'example.com:80', action: allow"));
        wrong(&rule("host: example.com, action: allow, typo: 1"));
        wrong("credentials: { a: { header: x-key, env: VIRTAX_API_KEY } }");
        wrong(
            "credentials: { a: { header: x-key, env: K } }\nrules: [{ name: a, host: '*', methods: [GET], paths: [/], inject_credential: a, action: allow }]",
        );
    }

    #[test]
    fn the_example_policy_compiles() {
        let example = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/policy.example.yaml"));
        let policy = Policy::load(example).unwrap();
        let models = "https://inference-api.openserv.ai/v1/models";
        assert_eq!(ask(&policy, "GET", models).0, Action::Allow);
        assert_eq!(ask(&policy, "DELETE", models).0, Action::Deny);
    }
}
