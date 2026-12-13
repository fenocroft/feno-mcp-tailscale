use anyhow::{Context, Result, ensure};
use reqwest::Url;
use serde_json::{Map, Value, json};
use tokio::io::AsyncReadExt;

use crate::{Dialect, Mesh, devices::text, items};

impl Mesh {
    pub(crate) async fn dns_and_acl(&self) -> Result<Value> {
        match self.dialect {
            Dialect::Tailscale => {
                let dns_path = ["tailnet", &self.tailnet, "dns", "configuration"];
                let acl_path = ["tailnet", &self.tailnet, "acl"];
                let (dns, policy) =
                    tokio::try_join!(self.api.get(&dns_path, &[]), self.api.get(&acl_path, &[]))?;
                Ok(json!({"dns": summarize_dns(&dns)?, "acl": summarize_policy(&policy)?}))
            }
            Dialect::Headscale => {
                let source = self.api.get(&["policy"], &[]).await?;
                let policy = source["policy"]
                    .as_str()
                    .context("Headscale did not return policy text")?;
                let policy = json5::from_str(policy)
                    .map_err(|_| anyhow::anyhow!("invalid Headscale policy"))?;
                let dns = if let Some(path) = &self.dns_snapshot {
                    let file = tokio::fs::File::open(path)
                        .await
                        .context("could not open Headscale DNS snapshot")?;
                    ensure!(
                        file.metadata().await?.is_file(),
                        "Headscale DNS snapshot must be a regular file"
                    );
                    let mut bytes = Vec::new();
                    file.take(65_537)
                        .read_to_end(&mut bytes)
                        .await
                        .context("could not read Headscale DNS snapshot")?;
                    ensure!(
                        bytes.len() <= 65_536,
                        "Headscale DNS snapshot exceeds size limit"
                    );
                    let dns = serde_json::from_slice(&bytes)
                        .map_err(|_| anyhow::anyhow!("invalid Headscale DNS snapshot"))?;
                    summarize_dns(&dns)?
                } else {
                    Value::Null
                };
                Ok(json!({"dns": dns, "acl": summarize_policy(&policy)?}))
            }
        }
    }
}

fn summarize_policy(policy: &Value) -> Result<Value> {
    ensure!(policy.is_object(), "invalid access policy");
    let tags: Vec<_> = policy["tagOwners"]
        .as_object()
        .into_iter()
        .flat_map(|tags| tags.keys())
        .filter(|tag| tag.starts_with("tag:"))
        .take(64)
        .filter_map(|tag| text(&json!(tag)))
        .collect();
    let mut actions = Map::new();
    for rule in items(&policy["ssh"]) {
        if let Some(action @ ("accept" | "check" | "reject")) = rule["action"].as_str() {
            let count = actions.entry(action).or_insert(json!(0));
            *count = json!(count.as_u64().unwrap_or_default() + 1);
        }
    }
    Ok(json!({
        "tags": tags, "acl_rules": items(&policy["acls"]).count(),
        "grants": items(&policy["grants"]).count(), "ssh_rules": items(&policy["ssh"]).count(),
        "ssh_actions": actions,
    }))
}

fn summarize_dns(dns: &Value) -> Result<Value> {
    ensure!(dns.is_object(), "invalid DNS configuration");
    let split: Map<_, _> = dns["splitDNS"]
        .as_object()
        .into_iter()
        .flat_map(|domains| domains.iter())
        .take(64)
        .filter_map(|(suffix, servers)| Some((domain(suffix)?, json!(resolvers(servers)))))
        .collect();
    let search: Vec<_> = items(&dns["searchPaths"])
        .take(64)
        .filter_map(|suffix| domain(suffix.as_str()?))
        .collect();
    Ok(json!({
        "magic_dns": dns["preferences"]["magicDNS"].as_bool(),
        "nameservers": resolvers(&dns["nameservers"]), "split_dns": split, "search_domains": search,
    }))
}

fn domain(value: &str) -> Option<String> {
    if value.is_empty()
        || value.len() > 253
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    {
        return None;
    }
    text(&json!(value))
}

fn resolvers(value: &Value) -> Vec<String> {
    items(value)
        .take(64)
        .filter_map(|entry| {
            let addr = entry.as_str().or_else(|| entry["address"].as_str())?;
            if let Ok(ip) = addr.parse::<std::net::IpAddr>() {
                return Some(ip.to_string());
            }
            // An HTTPS resolver may use its path or query to encode credentials.
            // Only expose the origin; never include login details or parameters.
            let url = Url::parse(addr).ok()?;
            if url.scheme() != "https" || url.host().is_none() {
                return None;
            }
            Some(url.origin().ascii_serialization())
        })
        .collect()
}
