use std::{collections::BTreeSet, net::IpAddr};

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde_json::{Value, json};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

#[derive(Clone, Copy)]
pub(crate) enum Dialect {
    Tailscale,
    Headscale,
}

pub(crate) struct Device {
    pub id: String,
    pub name: Option<String>,
    pub hostname: Option<String>,
    pub ips: Vec<IpAddr>,
    pub tags: BTreeSet<String>,
    pub online: Option<bool>,
    pub last_seen: Option<OffsetDateTime>,
    pub authorized: Option<bool>,
    pub expires: Option<OffsetDateTime>,
    pub advertised: BTreeSet<IpNet>,
    pub enabled: BTreeSet<IpNet>,
    pub external: bool,
    os: Option<String>,
    version: Option<String>,
    pub lock_problem: bool,
    connectivity: Value,
}

impl Device {
    pub(crate) fn decode(value: &Value, dialect: Dialect) -> Result<Self> {
        let headscale = matches!(dialect, Dialect::Headscale);
        let id = identifier(&value["id"]).context("backend returned invalid device ID")?;
        let tags = if headscale {
            ["tags", "validTags", "forcedTags"].as_slice()
        } else {
            ["tags"].as_slice()
        };
        let expiry = if headscale { "expiry" } else { "expires" };
        let online = if headscale {
            Some(proto_bool(&value["online"])?)
        } else {
            value["connectedToControl"].as_bool()
        };
        let ips = if headscale {
            "ipAddresses"
        } else {
            "addresses"
        };
        let mut connectivity = Value::Null;
        if let Some(info) = value["clientConnectivity"].as_object() {
            let latency = info
                .get("latency")
                .and_then(Value::as_object)
                .into_iter()
                .flatten()
                .take(64)
                .filter_map(|(region, data)| {
                    Some((
                        text(&json!(region))?,
                        json!({
                            "latency_ms": data["latencyMs"].as_f64()?,
                            "preferred": data["preferred"].as_bool(),
                        }),
                    ))
                })
                .collect::<serde_json::Map<_, _>>();
            connectivity =
                json!({"derp": text(&value["clientConnectivity"]["derp"]), "latency": latency});
        }
        Ok(Self {
            id,
            name: text(&value[if headscale { "givenName" } else { "name" }]),
            hostname: text(&value[if headscale { "name" } else { "hostname" }]),
            ips: items(&value[ips])
                .filter_map(|ip| ip.as_str()?.parse().ok())
                .collect(),
            tags: tags
                .iter()
                .flat_map(|field| items(&value[field]))
                .filter_map(text)
                .filter(|tag| tag.starts_with("tag:"))
                .collect(),
            online,
            last_seen: timestamp(&value["lastSeen"]),
            authorized: if headscale {
                Some(true)
            } else {
                value["authorized"].as_bool()
            },
            expires: if value["keyExpiryDisabled"].as_bool() == Some(true) {
                None
            } else {
                timestamp(&value[expiry])
            },
            advertised: networks(
                &value[if headscale {
                    "availableRoutes"
                } else {
                    "advertisedRoutes"
                }],
            )?,
            enabled: networks(
                &value[if headscale {
                    "approvedRoutes"
                } else {
                    "enabledRoutes"
                }],
            )?,
            external: value["isExternal"].as_bool().unwrap_or(false),
            os: text(&value["os"]),
            version: text(&value["clientVersion"]),
            lock_problem: value["tailnetLockError"]
                .as_str()
                .is_some_and(|error| !error.is_empty()),
            connectivity,
        })
    }

    pub(crate) fn summary(&self) -> Value {
        json!({
            "id": self.id, "name": self.name, "hostname": self.hostname, "ips": self.ips,
            "os": self.os, "client_version": self.version, "tags": self.tags,
            "online": self.online, "last_seen": self.last_seen.and_then(format_timestamp),
            "authorized": self.authorized, "key_expires": self.expires.and_then(format_timestamp),
            "advertised_routes": self.advertised, "enabled_routes": self.enabled,
            "exit_node_advertised": self.advertised.iter().any(|route| route.prefix_len() == 0),
            "exit_node_enabled": self.advertised.intersection(&self.enabled).any(|route| route.prefix_len() == 0),
            "tailnet_lock_problem": self.lock_problem,
        })
    }

    pub(crate) fn inspection(&self, local: Option<&Value>, now: OffsetDateTime) -> Value {
        let mut result = self.summary();
        result["days_until_key_expiry"] =
            json!(self.expires.map(|expiry| (expiry - now).whole_days()));
        result["control_connectivity"] = self.connectivity.clone();
        if let Some(status) = local {
            // Match on a tailnet IP, not the (non-unique) short hostname.
            let matches: Vec<_> = items(&status["Peer"])
                .chain(
                    status["Peer"]
                        .as_object()
                        .into_iter()
                        .flat_map(|peers| peers.values()),
                )
                .chain(std::iter::once(&status["Self"]))
                .filter(|peer| {
                    items(&peer["TailscaleIPs"]).any(|ip| {
                        ip.as_str()
                            .and_then(|ip| ip.parse::<IpAddr>().ok())
                            .is_some_and(|ip| self.ips.contains(&ip))
                    })
                })
                .take(2)
                .collect();
            if let [peer] = matches.as_slice() {
                result["local_connectivity"] = json!({
                    "derp": text(&peer["Relay"]),
                    "peer_relay": peer["PeerRelay"].as_str().is_some_and(|value| !value.is_empty()),
                    "direct": peer["CurAddr"].as_str().is_some_and(|value| !value.is_empty()),
                    "online": peer["Online"].as_bool(),
                    "active": peer["Active"].as_bool(),
                });
                if result["os"].is_null() {
                    result["os"] = json!(text(&peer["OS"]));
                }
                if std::ptr::eq(*peer, &status["Self"]) && result["client_version"].is_null() {
                    result["client_version"] = json!(text(&status["Version"]));
                }
            }
        }
        result
    }
}

pub(crate) fn items(value: &Value) -> impl Iterator<Item = &Value> {
    value.as_array().into_iter().flatten()
}

pub(crate) fn array<'a>(value: &'a Value, key: &str) -> Result<&'a [Value]> {
    value[key]
        .as_array()
        .map(Vec::as_slice)
        .context("control response is missing a required list")
}

/// ProtoJSON can omit default scalar and repeated fields.
pub(crate) fn proto_bool(value: &Value) -> Result<bool> {
    if value.is_null() {
        return Ok(false);
    }
    value.as_bool().context("invalid Headscale boolean")
}

pub(crate) fn proto_array<'a>(value: &'a Value, key: &str) -> Result<&'a [Value]> {
    ensure!(value.is_object(), "invalid Headscale response");
    if value[key].is_null() {
        return Ok(&[]);
    }
    array(value, key)
}

pub(crate) fn has_headscale_node_routes(node: &Value) -> bool {
    ["availableRoutes", "approvedRoutes", "subnetRoutes"]
        .iter()
        .any(|field| node.get(field).is_some())
}

pub(crate) fn identifier(value: &Value) -> Option<String> {
    if let Some(number) = value.as_u64() {
        return Some(number.to_string());
    }
    value.as_str().filter(|id| valid_id(id)).map(str::to_owned)
}

pub(crate) fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with("tskey-")
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}

pub(crate) fn text(value: &Value) -> Option<String> {
    let text = value.as_str()?.trim();
    if text.is_empty() {
        return None;
    }
    if text.contains("tskey-") {
        return Some("[REDACTED]".to_owned());
    }
    let text = feno_plugin_sdk::redact_secrets(text);
    Some(text[..text.floor_char_boundary(256)].to_owned())
}

pub(crate) fn networks(value: &Value) -> Result<BTreeSet<IpNet>> {
    ensure!(value.is_null() || value.is_array(), "invalid route list");
    items(value)
        .map(|route| {
            route
                .as_str()
                .and_then(parse_network)
                .context("invalid backend route")
        })
        .collect()
}

pub(crate) fn parse_network(value: &str) -> Option<IpNet> {
    let network: IpNet = value.parse().ok()?;
    Some(network.trunc())
}

fn timestamp(value: &Value) -> Option<OffsetDateTime> {
    let date = OffsetDateTime::parse(value.as_str()?, &Rfc3339).ok()?;
    (date.year() >= 1970).then_some(date)
}

pub(crate) fn format_timestamp(value: OffsetDateTime) -> Option<String> {
    value.format(&Rfc3339).ok()
}
