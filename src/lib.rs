mod devices;
mod events;
mod http;
mod mutations;
mod summary;

#[cfg(test)]
mod tests;

use std::{collections::BTreeMap, env, path::PathBuf};

use anyhow::{Context, Result, bail, ensure};
use devices::{
    Device, Dialect, array, has_headscale_node_routes, identifier, items, parse_network,
    proto_array, proto_bool, valid_id,
};
use feno_plugin_sdk::{ToolPlugin, events::CursorCodec};
use http::{Api, Auth, OAuth, check_status, client_builder, endpoint_unavailable, read_json, send};
use reqwest::{Client, Url};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::Mutex;

pub struct Mesh {
    api: Api,
    dialect: Dialect,
    tailnet: String,
    local: Option<Client>,
    dns_snapshot: Option<PathBuf>,
    legacy_key_user: Option<String>,
    writes: bool,
    mutation_lock: Mutex<()>,
    cursors: CursorCodec,
}

struct Config {
    dialect: Dialect,
    base: Url,
    auth: Auth,
    tailnet: String,
    local_socket: Option<PathBuf>,
    ca: Option<PathBuf>,
    dns_snapshot: Option<PathBuf>,
    legacy_key_user: Option<String>,
    writes: bool,
}

impl Mesh {
    pub fn from_env() -> Result<Self> {
        let dialect = match optional_env("TAILSCALE_DIALECT")?.as_deref() {
            None | Some("tailscale") => Dialect::Tailscale,
            Some("headscale") => Dialect::Headscale,
            _ => bail!("TAILSCALE_DIALECT must be tailscale or headscale"),
        };
        let mut config = match dialect {
            Dialect::Tailscale => {
                let key = optional_env("TAILSCALE_API_KEY")?;
                let id = optional_env("TAILSCALE_OAUTH_CLIENT_ID")?;
                let secret = optional_env("TAILSCALE_OAUTH_CLIENT_SECRET")?;
                let auth = match (key, id, secret) {
                    (Some(key), None, None) => Auth::Key(key),
                    (None, Some(id), Some(secret)) => Auth::OAuth(OAuth::new(id, secret)),
                    _ => bail!("set TAILSCALE_API_KEY or both OAuth client variables, exclusively"),
                };
                Config {
                    dialect,
                    auth,
                    base: Url::parse("https://api.tailscale.com/api/v2")?,
                    tailnet: optional_env("TAILSCALE_TAILNET")?.unwrap_or_else(|| "-".into()),
                    local_socket: None,
                    ca: None,
                    dns_snapshot: None,
                    legacy_key_user: None,
                    writes: false,
                }
            }
            Dialect::Headscale => {
                let mut base = Url::parse(&required_env("HEADSCALE_URL")?)
                    .map_err(|_| anyhow::anyhow!("invalid HEADSCALE_URL"))?;
                ensure!(
                    base.scheme() == "https"
                        && base.host().is_some()
                        && base.username().is_empty()
                        && base.password().is_none()
                        && base.query().is_none()
                        && base.fragment().is_none(),
                    "HEADSCALE_URL must be HTTPS without credentials, query or fragment"
                );
                base.path_segments_mut()
                    .expect("hierarchical HTTPS URL")
                    .pop_if_empty()
                    .extend(["api", "v1"]);
                Config {
                    dialect,
                    base,
                    auth: Auth::Key(required_env("HEADSCALE_API_KEY")?),
                    tailnet: "-".into(),
                    local_socket: None,
                    ca: optional_env("HEADSCALE_CA_CERT_PATH")?.map(PathBuf::from),
                    dns_snapshot: optional_env("HEADSCALE_DNS_SNAPSHOT")?.map(PathBuf::from),
                    legacy_key_user: optional_env("HEADSCALE_PREAUTH_USER")?,
                    writes: false,
                }
            }
        };
        config.local_socket = optional_env("TAILSCALE_LOCAL_SOCKET")?.map(PathBuf::from);
        config.writes = match optional_env("TAILSCALE_ALLOW_MUTATIONS")?.as_deref() {
            None | Some("false") => false,
            Some("true") => true,
            _ => bail!("TAILSCALE_ALLOW_MUTATIONS must be true or false"),
        };
        let mut random = [0; 32];
        let cursor_key = optional_env("TAILSCALE_CURSOR_KEY")?;
        let key = if let Some(key) = &cursor_key {
            key.as_bytes()
        } else {
            getrandom::fill(&mut random)
                .map_err(|_| anyhow::anyhow!("could not generate cursor signing key"))?;
            &random
        };
        Self::new(config, key)
    }

    fn new(config: Config, cursor_key: &[u8]) -> Result<Self> {
        ensure!(
            !config.tailnet.is_empty()
                && config.tailnet.len() <= 255
                && !matches!(config.tailnet.as_str(), "." | "..")
                && config
                    .tailnet
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".@_-".contains(&c)),
            "invalid TAILSCALE_TAILNET"
        );
        let local = config
            .local_socket
            .map(|path| {
                ensure!(
                    path.is_absolute(),
                    "TAILSCALE_LOCAL_SOCKET must be absolute"
                );
                client_builder()
                    .unix_socket(path)
                    .build()
                    .context("could not initialize Tailscale LocalAPI client")
            })
            .transpose()?;
        let cursors = CursorCodec::new(cursor_key)?
            .scoped(json!([config.base.as_str(), config.tailnet]).to_string());
        let api = Api::new(config.base, config.auth, config.ca.as_deref())?;
        Ok(Self {
            api,
            cursors,
            local,
            dialect: config.dialect,
            tailnet: config.tailnet,
            dns_snapshot: config.dns_snapshot,
            legacy_key_user: config.legacy_key_user,
            writes: config.writes,
            mutation_lock: Mutex::new(()),
        })
    }

    async fn local_status(&self) -> Result<Option<Value>> {
        let Some(local) = &self.local else {
            return Ok(None);
        };
        let response = send(local.get("http://local-tailscaled.sock/localapi/v0/status")).await?;
        Ok(Some(read_json(check_status(response)?).await?))
    }

    async fn devices(&self) -> Result<BTreeMap<String, Device>> {
        let (response, field) = match self.dialect {
            Dialect::Tailscale => (
                self.api
                    .get(&["tailnet", &self.tailnet, "devices"], &[("fields", "all")])
                    .await?,
                "devices",
            ),
            Dialect::Headscale => (self.api.get(&["node"], &[]).await?, "nodes"),
        };
        let raw = match self.dialect {
            Dialect::Tailscale => array(&response, field)?,
            Dialect::Headscale => proto_array(&response, field)?,
        };
        let mut devices = BTreeMap::new();
        for value in raw {
            let device = Device::decode(value, self.dialect)?;
            ensure!(
                devices.insert(device.id.clone(), device).is_none(),
                "backend returned duplicate device ID"
            );
        }
        // v0.23–0.25 store routes separately. Newer node responses can omit all
        // route fields when empty, so a removed legacy endpoint is expected here.
        if matches!(self.dialect, Dialect::Headscale)
            && !raw.is_empty()
            && !raw.iter().any(has_headscale_node_routes)
        {
            let response = match self.api.get(&["routes"], &[]).await {
                Ok(response) => response,
                Err(error) if endpoint_unavailable(&error) => return Ok(devices),
                Err(error) => return Err(error),
            };
            for route in proto_array(&response, "routes")? {
                let Some(node_id) = identifier(&route["node"]["id"]) else {
                    continue;
                };
                let Some(device) = devices.get_mut(&node_id) else {
                    continue;
                };
                let prefix = route["prefix"]
                    .as_str()
                    .and_then(parse_network)
                    .context("invalid Headscale route")?;
                if proto_bool(&route["advertised"])? {
                    device.advertised.insert(prefix);
                }
                if proto_bool(&route["enabled"])? {
                    device.enabled.insert(prefix);
                }
            }
        }
        Ok(devices)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListArgs {
    filter_tag: Option<String>,
    online_only: Option<bool>,
    query: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectArgs {
    device_id_or_name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoArgs {}

#[feno_plugin_sdk::async_trait]
impl ToolPlugin for Mesh {
    fn tools(&self) -> Vec<Value> {
        tools()
    }

    async fn call(&self, name: &str, arguments: Value) -> Result<Value> {
        match name {
            "list_devices" => {
                let args: ListArgs = parse_args(arguments)?;
                let query = args.query.map(|query| query.to_ascii_lowercase());
                let devices = self.devices().await?;
                let mut matching = devices.values().filter(|device| {
                    (!args.online_only.unwrap_or(false) || device.online == Some(true))
                        && args
                            .filter_tag
                            .as_ref()
                            .is_none_or(|tag| device.tags.contains(tag))
                        && query.as_ref().is_none_or(|q| {
                            [
                                Some(&device.id),
                                device.name.as_ref(),
                                device.hostname.as_ref(),
                            ]
                            .into_iter()
                            .flatten()
                            .any(|text| text.to_ascii_lowercase().contains(q))
                                || device.ips.iter().any(|ip| ip.to_string().contains(q))
                        })
                });
                let result: Vec<_> = matching.by_ref().take(100).map(Device::summary).collect();
                Ok(json!({"devices": result, "truncated": matching.next().is_some()}))
            }
            "inspect_device_and_routes" => {
                let args: InspectArgs = parse_args(arguments)?;
                let devices = self.devices().await?;
                let target = args.device_id_or_name.trim_end_matches('.');
                ensure!(!target.is_empty(), "empty device ID or name");
                let device = if let Some(device) = devices.get(target) {
                    device
                } else {
                    let mut matches = devices.values().filter(|device| {
                        [device.name.as_ref(), device.hostname.as_ref()]
                            .into_iter()
                            .flatten()
                            .any(|name| name.trim_end_matches('.').eq_ignore_ascii_case(target))
                    });
                    let device = matches.next().context("device not found")?;
                    ensure!(
                        matches.next().is_none(),
                        "ambiguous device name; use its ID"
                    );
                    device
                };
                let local = self.local_status().await;
                let mut result = device.inspection(
                    local.as_ref().ok().and_then(Option::as_ref),
                    OffsetDateTime::now_utc(),
                );
                if local.is_err() {
                    result["local_status_unavailable"] = json!(true);
                }
                Ok(result)
            }
            "get_dns_and_acl_summary" => {
                let _: NoArgs = parse_args(arguments)?;
                self.dns_and_acl().await
            }
            "authorize_or_tag_device" => self.authorize(parse_args(arguments)?).await,
            "revoke_or_disable_key" => self.revoke(parse_args(arguments)?).await,
            _ => bail!("unknown mesh tool"),
        }
    }
}

pub fn tools() -> Vec<Value> {
    fn tool(
        name: &str,
        description: &str,
        properties: Value,
        required: &[&str],
        read: bool,
    ) -> Value {
        json!({
            "name": name, "description": description,
            "inputSchema": {"type": "object", "properties": properties,
                "required": required, "additionalProperties": false},
            "annotations": {"readOnlyHint": read}
        })
    }
    vec![
        tool(
            "list_devices",
            "List mesh devices and routes.",
            json!({
                "filter_tag": {"type":"string"}, "online_only": {"type":"boolean"}, "query": {"type":"string"}
            }),
            &[],
            true,
        ),
        tool(
            "inspect_device_and_routes",
            "Inspect device, routes, key expiry and relay.",
            json!({
                "device_id_or_name": {"type":"string"}
            }),
            &["device_id_or_name"],
            true,
        ),
        tool(
            "get_dns_and_acl_summary",
            "Summarize DNS and access policy.",
            json!({}),
            &[],
            true,
        ),
        tool(
            "authorize_or_tag_device",
            "Approve a device or advertised subnet routes with fenod approval.",
            json!({
                "device_id": {"type":"string"}, "authorized": {"const": true},
                "approve_routes": {"type":"array","items":{"type":"string"},"maxItems":32}
            }),
            &["device_id"],
            false,
        ),
        tool(
            "revoke_or_disable_key",
            "Expire a pre-auth key with fenod approval.",
            json!({
                "key_id": {"type":"string"}
            }),
            &["key_id"],
            false,
        ),
    ]
}

fn parse_args<T: DeserializeOwned>(value: Value) -> Result<T> {
    ensure!(value.is_object(), "arguments must be an object");
    serde_json::from_value(value).map_err(|_| anyhow::anyhow!("invalid arguments"))
}

fn optional_env(name: &str) -> Result<Option<String>> {
    match env::var(name) {
        Ok(value) => {
            ensure!(!value.trim().is_empty(), "{name} must not be empty");
            Ok(Some(value))
        }
        Err(env::VarError::NotPresent) => Ok(None),
        Err(_) => bail!("invalid {name}"),
    }
}

fn required_env(name: &str) -> Result<String> {
    optional_env(name)?.with_context(|| format!("set {name}"))
}
