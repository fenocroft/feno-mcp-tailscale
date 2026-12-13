use std::collections::{BTreeMap, BTreeSet};

use feno_plugin_sdk::events::{
    CursorCodec, EventDescriptor, EventOccurrence, EventsPollPage, McpEventDeliveryMode,
    Sep3415Error, Sep3415EventSource,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};

use crate::{
    Mesh,
    devices::{Device, format_timestamp},
};

const MAX_CONDITIONS: usize = 480;
const MARK_WIDTH: usize = 24;
const POLL_MS: u64 = 30_000;
const MAX_AGE_MS: u64 = 3_600_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OfflineArgs {
    tag: Option<String>,
    hostnames: Option<Vec<String>>,
    offline_minutes: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpiryArgs {
    within_days: Option<u16>,
}

enum Filter {
    Offline {
        tag: Option<String>,
        hostnames: BTreeSet<String>,
        minutes: u16,
    },
    Pending,
    Expiry(u16),
}

impl Filter {
    fn parse(
        name: &str,
        args: &Value,
        base: &CursorCodec,
    ) -> Result<(Self, CursorCodec), Sep3415Error> {
        let invalid = |_| Sep3415Error::invalid_params("invalid mesh event filter");
        let (filter, scope) = match name {
            "device.offline" => {
                let args: OfflineArgs = crate::parse_args(args.clone()).map_err(invalid)?;
                let names = args.hostnames.unwrap_or_default();
                if names.len() > 100
                    || names.iter().any(|name| name.is_empty() || name.len() > 253)
                    || args
                        .tag
                        .as_ref()
                        .is_some_and(|tag| !tag.starts_with("tag:") || tag.len() > 128)
                {
                    return Err(Sep3415Error::invalid_params(
                        "invalid tag or hostname filter",
                    ));
                }
                let names: BTreeSet<_> = names
                    .iter()
                    .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
                    .collect();
                let minutes = args.offline_minutes.unwrap_or(5);
                let scope = json!([name, args.tag, names, minutes]);
                (
                    Self::Offline {
                        tag: args.tag,
                        hostnames: names,
                        minutes,
                    },
                    scope,
                )
            }
            "device.pending_approval" => {
                let _: crate::NoArgs = crate::parse_args(args.clone()).map_err(invalid)?;
                (Self::Pending, json!([name]))
            }
            "device.key_expiring_soon" => {
                let args: ExpiryArgs = crate::parse_args(args.clone()).map_err(invalid)?;
                let days = args.within_days.unwrap_or(14);
                (Self::Expiry(days), json!([name, days]))
            }
            _ => return Err(Sep3415Error::invalid_params("unknown mesh event")),
        };
        Ok((filter, base.scoped(scope.to_string())))
    }

    fn conditions(&self, device: &Device, now: OffsetDateTime, out: &mut BTreeMap<String, Value>) {
        let mut insert = |kind: &str, detail: &str, context: Value| {
            let hash = hash(json!([device.id, kind, detail]));
            let mut data =
                json!({"device_id": device.id, "hostname": device.hostname, "tags": device.tags});
            data["condition"] = json!(kind);
            data["detail"] = context;
            out.insert(hash[..MARK_WIDTH].to_owned(), data);
        };
        match self {
            Self::Offline {
                tag,
                hostnames,
                minutes,
            } => {
                if device.online != Some(false)
                    || tag.as_ref().is_some_and(|tag| !device.tags.contains(tag))
                    || (!hostnames.is_empty()
                        && ![device.hostname.as_ref(), device.name.as_ref()]
                            .into_iter()
                            .flatten()
                            .any(|name| {
                                hostnames.contains(&name.trim_end_matches('.').to_ascii_lowercase())
                            }))
                {
                    return;
                }
                if let Some(seen) = device.last_seen
                    && (now - seen) >= Duration::minutes(i64::from(*minutes))
                {
                    insert(
                        "offline",
                        "",
                        json!({"last_seen": format_timestamp(seen), "offline_minutes": (now-seen).whole_minutes()}),
                    );
                }
            }
            Self::Pending if !device.external => {
                if device.authorized == Some(false) {
                    insert(
                        "device",
                        "",
                        json!({"tailnet_lock_problem": device.lock_problem}),
                    );
                }
                for route in device
                    .advertised
                    .difference(&device.enabled)
                    .filter(|route| route.prefix_len() > 0)
                {
                    insert("route", &route.to_string(), json!({"route": route}));
                }
            }
            Self::Expiry(days) => {
                if let Some(expiry) = device.expires
                    && expiry >= now
                    && expiry - now <= Duration::days(i64::from(*days))
                    && let Some(timestamp) = format_timestamp(expiry)
                {
                    insert(
                        "key_expiry",
                        &timestamp,
                        json!({"expires": timestamp, "days_remaining": (expiry-now).whole_days()}),
                    );
                }
            }
            Self::Pending => {}
        }
    }
}

#[feno_plugin_sdk::async_trait]
impl Sep3415EventSource for Mesh {
    fn descriptors(&self) -> Vec<EventDescriptor> {
        [
            ("device.offline", "A device stayed offline.", json!({
                "tag":{"type":"string"}, "hostnames":{"type":"array","items":{"type":"string"}},
                "offline_minutes":{"type":"integer","default":5,"minimum":0,"maximum":65535}
            })),
            ("device.pending_approval", "A device or subnet route needs approval.", json!({})),
            ("device.key_expiring_soon", "A device key is nearing expiry.", json!({
                "within_days":{"type":"integer","default":14,"minimum":0,"maximum":65535}
            })),
        ].into_iter().map(|(name, description, properties)| EventDescriptor {
            name: name.to_owned(),
            description: description.to_owned(),
            input_schema: json!({"type":"object", "properties":properties, "additionalProperties":false}),
            delivery: vec![McpEventDeliveryMode::Poll, McpEventDeliveryMode::Push],
        }).collect()
    }

    async fn poll_events(
        &self,
        name: &str,
        args: &Value,
        cursor: Option<&str>,
        max_age_ms: Option<u64>,
        limit: usize,
    ) -> Result<EventsPollPage, Sep3415Error> {
        let (filter, codec) = Filter::parse(name, args, &self.cursors)?;
        let prior = cursor.map(|cursor| codec.decode(cursor)).transpose()?;
        let known = if let Some(prior) = &prior {
            if prior.last_id.len() % MARK_WIDTH != 0
                || prior.last_id.len() > MAX_CONDITIONS * MARK_WIDTH
                || !prior.last_id.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(Sep3415Error::InvalidCursor);
            }
            (0..prior.last_id.len())
                .step_by(MARK_WIDTH)
                .map(|index| &prior.last_id[index..index + MARK_WIDTH])
                .collect::<BTreeSet<_>>()
        } else {
            BTreeSet::new()
        };

        let devices = self.devices().await?;
        let now = OffsetDateTime::now_utc();
        let now_ms = feno_plugin_sdk::events::now_ms();
        let timestamp = format_timestamp(now)
            .ok_or_else(|| Sep3415Error::upstream("invalid observation time"))?;
        let mut active = BTreeMap::new();
        for device in devices.values() {
            filter.conditions(device, now, &mut active);
        }
        let mut truncated = active.len() > MAX_CONDITIONS;
        let active: BTreeMap<_, _> = active.into_iter().take(MAX_CONDITIONS).collect();
        let mut next = BTreeSet::new();
        let mut events = Vec::new();
        let mut has_more = false;
        if let Some(prior) = &prior {
            truncated |= now_ms.saturating_sub(prior.ts_ms)
                > max_age_ms.unwrap_or(MAX_AGE_MS).min(MAX_AGE_MS);
            for (mark, data) in &active {
                if known.contains(mark.as_str()) {
                    next.insert(mark.as_str());
                } else if events.len() < limit.clamp(1, 100) {
                    next.insert(mark.as_str());
                    events.push(EventOccurrence {
                        event_id: hash(json!([self.tailnet, name, mark, prior.ts_ms])),
                        name: name.to_owned(),
                        data: data.clone(),
                        cursor: None,
                        timestamp: timestamp.clone(),
                    });
                } else {
                    has_more = true;
                }
            }
        } else {
            next.extend(active.keys().map(String::as_str));
        }
        Ok(EventsPollPage {
            events,
            has_more,
            truncated,
            cursor: Some(codec.encode(now_ms, &next.into_iter().collect::<String>())?),
            next_poll_ms: Some(POLL_MS),
        })
    }
}

fn hash(value: Value) -> String {
    format!("{:x}", Sha256::digest(value.to_string().as_bytes()))
}
