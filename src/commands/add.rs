//! `zerokeys add`: puts an API and the variable with its key into a policy.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};

use crate::policy::{Action, CredentialSpec, Policy, PolicySpec, RuleSpec, normal_host};

/// What `add` is asked for.
pub struct Add {
    /// The API, and the path below which it may be called.
    pub url: String,
    /// The name of the variable that holds its key on the host.
    pub variable: String,
    /// What the policy calls it: the host, when none is given.
    pub name: Option<String>,
    pub header: String,
    /// What goes before the key: `Bearer ` for `Authorization`, when none is given.
    pub prefix: Option<String>,
    /// The methods it may be called with.
    pub methods: Vec<String>,
    pub policy: PathBuf,
}

/// Adds the API to the policy file, or makes the file.
pub fn add(asked: &Add) -> anyhow::Result<()> {
    let (name, credential, rule) = entry(asked)?;
    let there = match std::fs::read_to_string(&asked.policy) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).with_context(|| format!("{}", asked.policy.display())),
    };
    let text = added(there.as_deref(), &name, &credential, &rule)
        .with_context(|| format!("cannot add to {}", asked.policy.display()))?;
    write(&asked.policy, &text)?;
    eprintln!(
        "zerokeys: {} now allows {} on {}{} with the key from {}",
        asked.policy.display(),
        rule.methods.join(", "),
        rule.host,
        rule.paths.last().map_or("", String::as_str),
        credential.env,
    );
    eprintln!("zerokeys: set {} and run `zerokeys init`, so that the gateway has the key", credential.env);
    Ok(())
}

fn write(path: &Path, text: &str) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, text).with_context(|| format!("cannot write {}", path.display()))
}

fn entry(asked: &Add) -> anyhow::Result<(String, CredentialSpec, RuleSpec)> {
    let variable = &asked.variable;
    // Nothing of it is repeated: it may be the key itself, given by mistake.
    ensure!(
        variable.starts_with(|c: char| c.is_ascii_uppercase())
            && variable.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'),
        "give the name of the variable that holds the key, in capitals, such as MY_API_KEY, and not the key itself"
    );
    let url: http::Uri = asked.url.parse().context("the URL cannot be read")?;
    let authority = url.authority().context("give the whole URL, with https://")?;
    ensure!(url.scheme_str() == Some("https"), "the URL must start with https://: no key is sent over http");
    ensure!(
        !authority.as_str().contains('@') && url.query().is_none(),
        "give the URL without a user or a query"
    );
    let host = normal_host(authority.host());
    ensure!(!host.contains('*'), "give one host");
    let below = url.path().trim_end_matches('/');
    let mut paths = vec![format!("{below}/*")];
    if !below.is_empty() {
        paths.insert(0, below.to_owned());
    }
    let name = asked.name.clone().unwrap_or_else(|| host.clone());
    let bearer = if asked.header.eq_ignore_ascii_case("authorization") { "Bearer " } else { "" };
    let credential = CredentialSpec {
        header: asked.header.clone(),
        prefix: asked.prefix.clone().unwrap_or_else(|| bearer.to_owned()),
        env: variable.clone(),
    };
    let rule = RuleSpec {
        name: format!("allow-{name}"),
        host,
        methods: asked.methods.clone(),
        paths,
        ports: url.port_u16().filter(|port| *port != 443).into_iter().collect(),
        inject_credential: Some(name.clone()),
        allow_private: false,
        action: Action::Allow,
    };
    Ok((name, credential, rule))
}

/// The policy's text with the entry in it. The rest of the text stays as it
/// is, comments too, and the outcome is read back to see that it says just that.
fn added(
    there: Option<&str>,
    name: &str,
    credential: &CredentialSpec,
    rule: &RuleSpec,
) -> anyhow::Result<String> {
    let text = there.unwrap_or("version: 1\ndefault_action: freeze # allow | deny | freeze\n");
    let before = Policy::compile(PolicySpec::from_yaml(text)?)?;
    let mut wanted = before.spec().clone();
    if wanted.credentials.insert(name.to_owned(), credential.clone()).is_some() {
        bail!("it has a credential named {name:?}: change that, or give another --name");
    }
    if before.names(&rule.host) {
        bail!("it has rules for {}: change those by hand, as their order matters", rule.host);
    }
    wanted.rules.insert(0, rule.clone());

    let quoted = |text: &str| serde_json::Value::from(text).to_string();
    let list = |all: &[String]| all.iter().map(|one| quoted(one)).collect::<Vec<_>>().join(", ");
    let mut rule_lines = vec![
        format!("- name: {}", quoted(&rule.name)),
        format!("  host: {}", quoted(&rule.host)),
        format!("  methods: [{}]", list(&rule.methods)),
        format!("  paths: [{}]", list(&rule.paths)),
    ];
    if let [port] = rule.ports[..] {
        rule_lines.push(format!("  ports: [{port}]"));
    }
    rule_lines.push(format!("  inject_credential: {}", quoted(name)));
    rule_lines.push("  action: allow".to_owned());
    let credential_lines = [
        format!("{}:", quoted(name)),
        format!("  header: {}", quoted(&credential.header)),
        format!("  prefix: {}", quoted(&credential.prefix)),
        format!("  env: {}", quoted(&credential.env)),
    ];
    let text = under(&under(text, "credentials:", &credential_lines), "rules:", &rule_lines);
    match PolicySpec::from_yaml(&text) {
        Ok(read) if read == wanted => {}
        _ => bail!("its layout is not one this can add to: put the entry in by hand, as the README shows"),
    }
    Policy::compile(wanted)?;
    Ok(text)
}

/// Puts the lines first in the block with this key, and makes the block if there is none.
fn under(text: &str, key: &str, lines: &[String]) -> String {
    let mut all: Vec<String> = text.lines().map(str::to_owned).collect();
    let is_key = |line: &String| {
        line.strip_prefix(key).is_some_and(|rest| rest.trim().is_empty() || rest.trim().starts_with('#'))
    };
    let at = all.iter().position(is_key).unwrap_or_else(|| {
        all.extend([String::new(), key.to_owned()]);
        all.len() - 1
    });
    let content = |line: &&String| !line.trim().is_empty() && !line.trim_start().starts_with('#');
    let indent = match all[at + 1..].iter().find(content) {
        Some(next) if next.starts_with([' ', '-']) => next.len() - next.trim_start().len(),
        _ => 2,
    };
    let entry = lines.iter().map(|line| format!("{:indent$}{line}", ""));
    all.splice(at + 1..at + 1, entry.collect::<Vec<_>>());
    all.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPENSERV: &str = "https://inference-api.openserv.ai/v1";

    fn asked(policy: &Path, url: &str, variable: &str) -> Add {
        Add {
            url: url.to_owned(),
            variable: variable.to_owned(),
            name: None,
            header: "Authorization".to_owned(),
            prefix: None,
            methods: vec!["GET".to_owned(), "POST".to_owned()],
            policy: policy.to_owned(),
        }
    }

    #[test]
    fn any_api_can_be_added_to_a_new_policy_and_to_one_that_is_there() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("new").join("policy.yaml");
        add(&asked(&path, OPENSERV, "SERV_API_KEY")).unwrap();
        let other = Add {
            name: Some("wiki".to_owned()),
            header: "x-api-key".to_owned(),
            ..asked(&path, "https://en.wikipedia.org:8443/", "WIKI_KEY")
        };
        add(&other).unwrap();
        let policy = Policy::load(&path).unwrap();
        let spec = policy.spec();
        assert_eq!(spec.default_action, Action::Freeze);
        assert_eq!(spec.credentials["inference-api.openserv.ai"].prefix, "Bearer ");
        assert_eq!(spec.credentials["wiki"].prefix, "");
        assert_eq!(spec.rules[0].ports, [8443]);
        assert_eq!(spec.rules[0].paths, ["/*"]);
        assert_eq!(spec.rules[1].paths, ["/v1", "/v1/*"]);
    }

    #[test]
    fn what_a_policy_says_already_is_kept() {
        let example = concat!(env!("CARGO_MANIFEST_DIR"), "/policy.example.yaml");
        let text = std::fs::read_to_string(example).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.yaml");
        std::fs::write(&path, &text).unwrap();
        // It has rules for OpenServ, and they stay as they are.
        add(&asked(&path, OPENSERV, "SERV_API_KEY")).unwrap_err();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);

        add(&asked(&path, "https://en.wikipedia.org", "WIKI_KEY")).unwrap();
        let now = std::fs::read_to_string(&path).unwrap();
        let mut rest = now.lines();
        assert!(text.lines().all(|line| rest.any(|other| other == line)), "{now}");
    }

    #[test]
    fn a_key_given_in_place_of_its_variable_is_refused_and_not_repeated() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.yaml");
        let key = crate::config::generated_key();
        let said = format!("{:#}", add(&asked(&path, OPENSERV, &key)).unwrap_err());
        assert!(said.contains("not the key itself") && !said.contains(&key));
        for url in ["http://inference-api.openserv.ai", "inference-api.openserv.ai", "https://a@openserv.ai"]
        {
            add(&asked(&path, url, "SERV_API_KEY")).unwrap_err();
        }
        add(&asked(&path, OPENSERV, "VIRTAX_API_KEY")).unwrap_err();
        assert!(!path.exists());
    }
}
