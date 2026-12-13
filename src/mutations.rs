use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::devices::networks;
use crate::{
    Dialect, Mesh, endpoint_unavailable, has_headscale_node_routes, identifier, parse_network,
    proto_array, proto_bool, valid_id,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AuthorizeArgs {
    device_id: String,
    authorized: Option<bool>,
    approve_routes: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RevokeArgs {
    key_id: String,
}

impl Mesh {
    pub(crate) async fn authorize(&self, args: AuthorizeArgs) -> Result<Value> {
        ensure!(
            self.writes,
            "PERMISSION_DENIED: mesh mutations are disabled"
        );
        ensure!(valid_id(&args.device_id), "invalid device ID");
        ensure!(
            args.authorized != Some(false),
            "PERMISSION_DENIED: deauthorization is disabled"
        );
        let requested = args.approve_routes.unwrap_or_default();
        ensure!(requested.len() <= 32, "too many subnet routes");
        let routes = requested
            .iter()
            .map(|prefix| {
                parse_network(prefix)
                    .filter(|net| net.prefix_len() > 0)
                    .context("approve_routes requires non-default CIDR subnet routes")
            })
            .collect::<Result<BTreeSet<_>>>()?;
        ensure!(
            args.authorized == Some(true) || !routes.is_empty(),
            "specify authorized=true or a subnet route"
        );

        // fenod enforces require_approval. Serialize reads and writes within this process
        // because the modern route endpoints replace the existing approval set.
        let _lock = self.mutation_lock.lock().await;
        match self.dialect {
            Dialect::Tailscale => {
                self.authorize_tailscale(&args.device_id, args.authorized, routes)
                    .await
            }
            Dialect::Headscale => {
                self.approve_headscale(&args.device_id, args.authorized, routes)
                    .await
            }
        }
    }

    async fn authorize_tailscale(
        &self,
        id: &str,
        authorize: Option<bool>,
        routes: BTreeSet<IpNet>,
    ) -> Result<Value> {
        // The device-specific API is global. Constrain writes to the configured tailnet,
        // even when the credential can see devices outside it.
        let devices = self.devices().await?;
        let enrolled = devices
            .get(id)
            .context("device is not in the configured tailnet")?;
        ensure!(
            !enrolled.external,
            "PERMISSION_DENIED: shared devices cannot be modified"
        );
        let device = self.api.get(&["device", id], &[]).await?;
        ensure!(
            identifier(&device["id"]).as_deref() == Some(id),
            "backend returned mismatched device ID"
        );
        ensure!(
            device["isExternal"].as_bool() != Some(true),
            "PERMISSION_DENIED: shared devices cannot be modified"
        );
        let authorized = device["authorized"].as_bool();
        if authorize.is_some() {
            ensure!(
                authorized.is_some(),
                "backend did not report device authorization"
            );
        }
        let mut merged = None;
        if !routes.is_empty() {
            let state = self.api.get(&["device", id, "routes"], &[]).await?;
            // Unlike protobuf lists, a missing SaaS enabled list is not evidence
            // that no routes are approved.
            ensure!(
                state["enabledRoutes"].is_array(),
                "backend did not report the enabled route list"
            );
            merged = merge_routes(&state, "advertisedRoutes", "enabledRoutes", &routes)?;
        }
        let newly_authorized = authorize == Some(true) && authorized == Some(false);
        if newly_authorized {
            self.api
                .write(
                    Method::POST,
                    &["device", id, "authorized"],
                    Some(json!({"authorized": true})),
                )
                .await?;
        }
        if let Some(merged) = merged {
            self.api
                .write(
                    Method::POST,
                    &["device", id, "routes"],
                    Some(json!({"routes": merged})),
                )
                .await
                .with_context(|| {
                    if newly_authorized {
                        "device was authorized but subnet route approval failed"
                    } else {
                        "subnet route approval failed"
                    }
                })?;
        }
        Ok(
            json!({"device_id": id, "authorized": if newly_authorized { Some(true) } else { authorized }, "approved_routes": routes}),
        )
    }

    async fn approve_headscale(
        &self,
        id: &str,
        authorize: Option<bool>,
        routes: BTreeSet<IpNet>,
    ) -> Result<Value> {
        ensure!(
            id.parse::<u64>().is_ok_and(|id| id > 0),
            "invalid Headscale node ID"
        );
        let response = self.api.get(&["node", id], &[]).await?;
        let node = &response["node"];
        ensure!(
            identifier(&node["id"]).as_deref() == Some(id),
            "backend returned mismatched Headscale node ID"
        );
        // Headscale only returns registered nodes; its registration endpoint accepts
        // an enrollment ID and a user, which are not interchangeable with a node ID.
        if !routes.is_empty() {
            if has_headscale_node_routes(node) {
                if let Some(merged) =
                    merge_routes(node, "availableRoutes", "approvedRoutes", &routes)?
                {
                    self.api
                        .write(
                            Method::POST,
                            &["node", id, "approve_routes"],
                            Some(json!({"routes": merged})),
                        )
                        .await?;
                }
            } else {
                self.approve_legacy_routes(id, &routes).await?;
            }
        }
        Ok(
            json!({"device_id": id, "authorized": true, "already_registered": authorize == Some(true), "approved_routes": routes}),
        )
    }

    async fn approve_legacy_routes(&self, id: &str, requested: &BTreeSet<IpNet>) -> Result<()> {
        let response = match self.api.get(&["node", id, "routes"], &[]).await {
            Ok(response) => response,
            // Modern Headscale omitted its empty route lists on this node.
            Err(error) if endpoint_unavailable(&error) => {
                anyhow::bail!("subnet route is not advertised by this device");
            }
            Err(error) => return Err(error),
        };
        let mut advertised = BTreeMap::new();
        for route in proto_array(&response, "routes")? {
            if !proto_bool(&route["advertised"])? {
                continue;
            }
            ensure!(
                identifier(&route["node"]["id"]).as_deref() == Some(id),
                "backend route belongs to another node"
            );
            let prefix = route["prefix"]
                .as_str()
                .and_then(parse_network)
                .context("invalid Headscale route")?;
            let route_id = identifier(&route["id"])
                .filter(|id| id.parse::<u64>().is_ok_and(|id| id > 0))
                .context("invalid Headscale route ID")?;
            let enabled = proto_bool(&route["enabled"])?;
            ensure!(
                advertised.insert(prefix, (route_id, enabled)).is_none(),
                "duplicate Headscale subnet route"
            );
        }
        ensure!(
            requested.iter().all(|route| advertised.contains_key(route)),
            "subnet route is not advertised by this device"
        );
        let pending = requested.iter().filter_map(|prefix| {
            let (id, enabled) = &advertised[prefix];
            (!enabled).then_some(id)
        });
        for (done, route_id) in pending.enumerate() {
            self.api
                .write(Method::POST, &["routes", route_id, "enable"], None)
                .await
                .with_context(|| {
                    format!("Headscale subnet route approval failed after {done} successful writes")
                })?;
        }
        Ok(())
    }

    pub(crate) async fn revoke(&self, args: RevokeArgs) -> Result<Value> {
        ensure!(
            self.writes,
            "PERMISSION_DENIED: mesh mutations are disabled"
        );
        let id = args.key_id;
        ensure!(valid_id(&id), "invalid pre-auth key ID");
        let _lock = self.mutation_lock.lock().await;
        match self.dialect {
            Dialect::Tailscale => {
                let path = ["tailnet", &self.tailnet, "keys", &id];
                let key = self.api.get(&path, &[]).await?;
                ensure!(
                    identifier(&key["id"]).as_deref() == Some(&id) && key["keyType"] == "auth",
                    "PERMISSION_DENIED: only verified device auth keys can be revoked"
                );
                if key["invalid"].as_bool() != Some(true) {
                    self.api.write(Method::DELETE, &path, None).await?;
                }
            }
            Dialect::Headscale => self.expire_headscale_key(&id).await?,
        }
        Ok(json!({"key_id": id, "expired_or_revoked": true}))
    }

    async fn expire_headscale_key(&self, id: &str) -> Result<()> {
        ensure!(
            id.parse::<u64>().is_ok_and(|id| id > 0),
            "invalid Headscale pre-auth key ID"
        );
        let query = self.legacy_key_user.as_deref().map(|user| [("user", user)]);
        let keys = self
            .api
            .get(
                &["preauthkey"],
                query.as_ref().map_or(&[], |query| query.as_slice()),
            )
            .await
            .with_context(|| {
                if query.is_none() {
                    "Headscale pre-auth key listing failed; v0.23–0.27 require HEADSCALE_PREAUTH_USER"
                } else {
                    "Headscale pre-auth key listing failed for the configured owner"
                }
            })?;
        let mut matching = proto_array(&keys, "preAuthKeys")?
            .iter()
            .filter(|key| identifier(&key["id"]).as_deref() == Some(id));
        let key = matching
            .next()
            .context("Headscale pre-auth key ID not found")?;
        ensure!(
            matching.next().is_none(),
            "duplicate Headscale pre-auth key ID"
        );
        let body = if let Some(user) = &self.legacy_key_user {
            let owner_matches = if let Some(name) = key["user"].as_str() {
                // v0.23–0.25 use the user name as a protobuf string.
                name == user
            } else {
                // v0.26–0.27 use uint64; ProtoJSON encodes it as a decimal string.
                user.parse::<u64>().is_ok_and(|id| id > 0)
                    && identifier(&key["user"]["id"]).as_deref() == Some(user)
            };
            ensure!(owner_matches, "Headscale key belongs to another user");
            let secret = key["key"]
                .as_str()
                .filter(|secret| !secret.is_empty())
                .context("backend did not return legacy Headscale pre-auth key material")?;
            json!({"user": user, "key": secret})
        } else {
            json!({"id": id})
        };
        self.api
            .write(Method::POST, &["preauthkey", "expire"], Some(body))
            .await
    }
}

fn merge_routes(
    state: &Value,
    advertised: &str,
    enabled: &str,
    requested: &BTreeSet<IpNet>,
) -> Result<Option<BTreeSet<IpNet>>> {
    let advertised = networks(&state[advertised])?;
    ensure!(
        requested.is_subset(&advertised),
        "subnet route is not advertised by this device"
    );
    let mut approved = networks(&state[enabled])?;
    if requested.is_subset(&approved) {
        return Ok(None);
    }
    approved.extend(requested);
    Ok(Some(approved))
}
