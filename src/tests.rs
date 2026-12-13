use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use feno_plugin_sdk::{
    events::Sep3415EventSource,
    testing::{StdioHarness, assert_tools_token_budget, spawn_tools_events},
};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, body_string, header, method, path, query_param},
};

use super::*;

fn mesh(server: &MockServer, dialect: Dialect, auth: Auth, writes: bool) -> Mesh {
    let prefix = match dialect {
        Dialect::Tailscale => "v2",
        Dialect::Headscale => "v1",
    };
    Mesh::new(
        Config {
            dialect,
            base: Url::parse(&format!("{}/api/{prefix}", server.uri())).unwrap(),
            auth,
            tailnet: "-".into(),
            local_socket: None,
            ca: None,
            dns_snapshot: None,
            legacy_key_user: None,
            writes,
        },
        &[21; 32],
    )
    .unwrap()
}

async fn rpc(sdk: &mut StdioHarness, method: &str, params: Value) -> Value {
    sdk.send(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
        .await
        .unwrap();
    let response = sdk.recv().await.unwrap().unwrap();
    assert!(response["error"].is_null(), "{response}");
    response["result"].clone()
}

async fn tool(sdk: &mut StdioHarness, name: &str, args: Value) -> Value {
    let output = rpc(sdk, "tools/call", json!({"name":name, "arguments":args})).await;
    assert_ne!(output["isError"], true, "{output}");
    output["structuredContent"].clone()
}

async fn pending(sdk: &mut StdioHarness, cursor: Option<&Value>, limit: usize) -> Value {
    let mut params = json!({"name":"device.pending_approval","limit":limit});
    if let Some(cursor) = cursor {
        params["cursor"] = cursor.clone();
    }
    rpc(sdk, "events/poll", params).await
}

#[test]
fn schema_budget_and_safety() {
    let schemas = tools();
    assert_tools_token_budget(&schemas, 780);
    let names: Vec<_> = schemas
        .iter()
        .map(|schema| schema["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "list_devices",
            "inspect_device_and_routes",
            "get_dns_and_acl_summary",
            "authorize_or_tag_device",
            "revoke_or_disable_key",
        ]
    );
    for (index, schema) in schemas.iter().enumerate() {
        assert_eq!(schema["annotations"]["readOnlyHint"], index < 3);
        assert_eq!(schema["inputSchema"]["additionalProperties"], false);
    }
    let arguments = &schemas[3]["inputSchema"]["properties"];
    assert_eq!(arguments["authorized"]["const"], true);
    assert!(arguments.get("tags").is_none());
}

#[tokio::test]
async fn tailscale_and_headscale_wiremock_test() {
    let server = MockServer::start().await;
    let token_requests = Arc::new(AtomicUsize::new(0));
    Mock::given(method("POST")).and(path("/api/v2/oauth/token"))
        .and(header("authorization", "Basic Y2xpZW50OnNlY3JldA=="))
        .and(body_string("grant_type=client_credentials"))
        .respond_with(move |_: &wiremock::Request| {
            let version = token_requests.fetch_add(1, Ordering::SeqCst) + 1;
            ResponseTemplate::new(200).set_body_json(json!({
                "access_token": format!("synthetic-{version}"), "token_type":"Bearer", "expires_in":3600
            }))
        }).expect(2).mount(&server).await;
    let list_path = "/api/v2/tailnet/-/devices";
    Mock::given(method("GET"))
        .and(path(list_path))
        .and(header("authorization", "Bearer synthetic-1"))
        .respond_with(ResponseTemplate::new(401))
        .expect(1)
        .mount(&server)
        .await;
    let cloud_ready = Arc::new(AtomicUsize::new(0));
    let cloud_state = cloud_ready.clone();
    Mock::given(method("GET")).and(path(list_path)).and(query_param("fields", "all"))
        .and(header("authorization", "Bearer synthetic-2"))
        .respond_with(move |_: &wiremock::Request| {
            let state = cloud_state.load(Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(json!({"devices":[{
                "id":"device1", "hostname":"router", "name":"router.example.ts.net",
                "addresses":["100.100.1.1"], "os":"linux", "clientVersion":"1.88.1",
                "authorized":state != 1, "connectedToControl":true, "tags":["tag:router"],
                "advertisedRoutes":if state > 0 { vec!["10.1.0.0/24", "10.2.0.0/24"] } else { vec![] },
                "enabledRoutes":["10.1.0.0/24"], "nodeKey":"never-output-this"
            }]}))
        }).expect(6).mount(&server).await;
    Mock::given(method("GET"))
        .and(path("/api/v2/device/device1"))
        .and(header("authorization", "Bearer synthetic-2"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"id":"device1","authorized":false,"isExternal":false})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/device/device1/routes"))
        .and(header("authorization", "Bearer synthetic-2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "advertisedRoutes":["10.2.0.0/24"], "enabledRoutes":["10.1.0.0/24"]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v2/device/device1/authorized"))
        .and(header("authorization", "Bearer synthetic-2"))
        .and(body_json(json!({"authorized":true})))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v2/device/device1/routes"))
        .and(header("authorization", "Bearer synthetic-2"))
        .and(body_json(json!({"routes":["10.1.0.0/24","10.2.0.0/24"]})))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    let cloud = mesh(
        &server,
        Dialect::Tailscale,
        Auth::OAuth(OAuth::new("client".into(), "secret".into())),
        true,
    );
    let mut sdk = spawn_tools_events(cloud);
    sdk.initialize().await.unwrap();
    let events = rpc(&mut sdk, "events/list", json!({})).await;
    assert_eq!(events["events"].as_array().unwrap().len(), 3);
    let tool_list = rpc(&mut sdk, "tools/list", json!({})).await;
    let total_schema_bytes = tool_list.to_string().len() + events.to_string().len();
    assert!(total_schema_bytes.div_ceil(4) <= 950);
    let listed = tool(
        &mut sdk,
        "list_devices",
        json!({"online_only":true,"filter_tag":"tag:router","query":"ROUTER"}),
    )
    .await;
    assert_eq!(listed["devices"][0]["ips"], json!(["100.100.1.1"]));
    assert!(!listed.to_string().contains("never-output-this"));
    let first = pending(&mut sdk, None, 1).await;
    assert_eq!(first["events"], json!([]));
    cloud_ready.store(1, Ordering::SeqCst);
    let delta = pending(&mut sdk, Some(&first["cursor"]), 1).await;
    let next = pending(&mut sdk, Some(&delta["cursor"]), 1).await;
    assert_eq!(delta["hasMore"], true);
    assert_eq!(next["hasMore"], false);
    let conditions: BTreeSet<_> = [&delta, &next]
        .into_iter()
        .map(|page| page["events"][0]["data"]["condition"].as_str().unwrap())
        .collect();
    assert_eq!(conditions, BTreeSet::from(["device", "route"]));
    assert_eq!(
        pending(&mut sdk, Some(&next["cursor"]), 1).await["events"],
        json!([])
    );
    let approval = tool(
        &mut sdk,
        "authorize_or_tag_device",
        json!({
            "device_id":"device1", "authorized":true, "approve_routes":["10.2.0.0/24"]
        }),
    )
    .await;
    assert_eq!(approval["authorized"], true);
    sdk.shutdown().await.unwrap();

    let advertised = Arc::new(AtomicUsize::new(0));
    let route_state = advertised.clone();
    let hs_list = "/api/v1/node";
    Mock::given(method("GET"))
        .and(path(hs_list))
        .and(header("authorization", "Bearer hs-test"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"nodes":[{
            "id":"15","name":"router","givenName":"router-node","ipAddresses":["100.64.0.15"],
            "forcedTags":["tag:router"],"online":true
        }]})))
        .expect(3)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/routes"))
        .and(header("authorization", "Bearer hs-test"))
        .respond_with(move |_: &wiremock::Request| {
            ResponseTemplate::new(200).set_body_json(json!({"routes":[{
                "id":"7","node":{"id":"15"},"prefix":"10.20.0.0/24",
                "advertised":route_state.load(Ordering::SeqCst) > 0
            }]}))
        })
        .expect(3)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/node/15"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"node":{"id":"15"}})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/node/15/routes"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "routes":[{"id":"7","node":{"id":"15"},"prefix":"10.20.0.0/24","advertised":true}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/routes/7/enable"))
        .and(header("authorization", "Bearer hs-test"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    let headscale = mesh(
        &server,
        Dialect::Headscale,
        Auth::Key("hs-test".into()),
        true,
    );
    let mut sdk = spawn_tools_events(headscale);
    sdk.initialize().await.unwrap();
    let listed = tool(
        &mut sdk,
        "list_devices",
        json!({"filter_tag":"tag:router","online_only":true}),
    )
    .await;
    assert_eq!(listed["devices"][0]["ips"], json!(["100.64.0.15"]));
    let first = pending(&mut sdk, None, 10).await;
    advertised.store(1, Ordering::SeqCst);
    let delta = pending(&mut sdk, Some(&first["cursor"]), 10).await;
    assert_eq!(
        delta["events"][0]["data"]["detail"]["route"],
        "10.20.0.0/24"
    );
    let approval = tool(
        &mut sdk,
        "authorize_or_tag_device",
        json!({
            "device_id":"15", "authorized":true, "approve_routes":["10.20.0.0/24"]
        }),
    )
    .await;
    assert_eq!(approval["approved_routes"], json!(["10.20.0.0/24"]));
    sdk.shutdown().await.unwrap();
    server.verify().await;
}

#[tokio::test]
async fn modern_headscale_merges_routes_and_expires_only_preauth_ids() {
    let server = MockServer::start().await;
    let mesh = mesh(
        &server,
        Dialect::Headscale,
        Auth::Key("synthetic".into()),
        true,
    );
    Mock::given(method("GET"))
        .and(path("/api/v1/node/15"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"node":{
            "id":"15", "availableRoutes":["10.20.0.0/24"],"approvedRoutes":["10.21.0.0/24"]
        }})))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/node/15/approve_routes"))
        .and(body_json(
            json!({"routes":["10.20.0.0/24", "10.21.0.0/24"]}),
        ))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        mesh.call(
            "authorize_or_tag_device",
            json!({"device_id":"15","approve_routes":["10.99.0.0/24"]})
        )
        .await
        .is_err()
    );
    mesh.call(
        "authorize_or_tag_device",
        json!({"device_id":"15","approve_routes":["10.20.0.0/24"]}),
    )
    .await
    .unwrap();
    Mock::given(method("GET"))
        .and(path("/api/v1/preauthkey"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"preAuthKeys":[{"id":"3","key":"mock-secret"}]})),
        )
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/preauthkey/expire"))
        .and(body_json(json!({"id":"3"})))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        mesh.call("revoke_or_disable_key", json!({"key_id":"500"}))
            .await
            .is_err()
    );
    let expired = mesh
        .call("revoke_or_disable_key", json!({"key_id":"3"}))
        .await
        .unwrap();
    assert!(!expired.to_string().contains("mock-secret"));
}

#[tokio::test]
async fn headscale_v0271_omitted_node_fields_and_first_route_approval() {
    let server = MockServer::start().await;
    let mesh = mesh(
        &server,
        Dialect::Headscale,
        Auth::Key("synthetic".into()),
        true,
    );
    let nodes = Mock::given(method("GET"))
        .and(path("/api/v1/node"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "nodes":[{"id":"15","name":"router","online":true}]
        })))
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/routes"))
        .respond_with(
            ResponseTemplate::new(404).set_body_json(json!({"code":5,"message":"Not Found"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    let filter = json!({"offline_minutes":5});
    let baseline = mesh
        .poll_events("device.offline", &filter, None, None, 10)
        .await
        .unwrap();
    assert!(baseline.events.is_empty());
    drop(nodes);

    let router = json!({
        "id":"15","name":"router","lastSeen":"2024-11-25T12:00:00Z",
        "availableRoutes":["10.20.0.0/24"]
    });
    Mock::given(method("GET"))
        .and(path("/api/v1/node"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"nodes":[router]})))
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/node/15"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"node":router})))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/node/15/approve_routes"))
        .and(body_json(json!({"routes":["10.20.0.0/24"]})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;

    let list = mesh.call("list_devices", json!({})).await.unwrap();
    assert_eq!(list["devices"][0]["online"], false);
    assert_eq!(list["devices"][0]["enabled_routes"], json!([]));
    let offline = mesh
        .poll_events(
            "device.offline",
            &filter,
            baseline.cursor.as_deref(),
            None,
            10,
        )
        .await
        .unwrap();
    assert_eq!(offline.events[0].data["device_id"], "15");
    let approved = mesh
        .call(
            "authorize_or_tag_device",
            json!({
                "device_id":"15", "approve_routes":["10.20.0.0/24"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(approved["approved_routes"], json!(["10.20.0.0/24"]));
    assert_eq!(server.received_requests().await.unwrap().len(), 6);
}

#[tokio::test]
async fn headscale_v0271_expiry_uses_numeric_owner_and_selects_by_key_id() {
    let server = MockServer::start().await;
    let mut mesh = mesh(
        &server,
        Dialect::Headscale,
        Auth::Key("synthetic".into()),
        true,
    );
    let missing_owner = Mock::given(method("GET"))
        .and(path("/api/v1/preauthkey"))
        .respond_with(
            ResponseTemplate::new(500).set_body_json(json!({"code":2,"message":"user not found"})),
        )
        .expect(1)
        .mount_as_scoped(&server)
        .await;
    let error = mesh
        .call("revoke_or_disable_key", json!({"key_id":"41"}))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("HEADSCALE_PREAUTH_USER"));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    drop(missing_owner);

    let owner = "9007199254740993";
    let secret = "0123456789abcdef0123456789abcdef0123456789abcdef";
    mesh.legacy_key_user = Some(owner.into());
    Mock::given(method("GET"))
        .and(path("/api/v1/preauthkey"))
        .and(query_param("user", owner))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "preAuthKeys":[
                {"id":"40","user":{"id":owner,"name":"operator"},"key":"other-key"},
                {"id":"41","user":{"id":owner,"name":"operator"},"key":secret},
                {"id":"42","user":{"id":"2","name":"unrelated"},"key":"wrong-owner-key"},
                {"id":"43","user":{"id":owner},"key":"duplicate-first"},
                {"id":"43","user":{"id":owner},"key":"duplicate-second"}
            ]
        })))
        .expect(4)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/preauthkey/expire"))
        .and(body_json(json!({"user":owner,"key":secret})))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(1)
        .mount(&server)
        .await;
    for id in ["42", "43", "999", secret] {
        let error = mesh
            .call("revoke_or_disable_key", json!({"key_id":id}))
            .await
            .unwrap_err();
        assert!(!format!("{error:#}").contains(secret));
    }
    let expired = mesh
        .call("revoke_or_disable_key", json!({"key_id":"41"}))
        .await
        .unwrap();
    assert_eq!(expired, json!({"key_id":"41","expired_or_revoked":true}));
    assert_eq!(server.received_requests().await.unwrap().len(), 6);
}

#[tokio::test]
async fn restricted_mutations_reject_deauthorization_credentials_and_unsafe_routes() {
    let server = MockServer::start().await;
    let disabled = mesh(
        &server,
        Dialect::Tailscale,
        Auth::Key("synthetic".into()),
        false,
    );
    assert!(
        disabled
            .call(
                "authorize_or_tag_device",
                json!({"device_id":"abc","authorized":true})
            )
            .await
            .is_err()
    );
    let plugin = mesh(
        &server,
        Dialect::Tailscale,
        Auth::Key("synthetic".into()),
        true,
    );
    for arguments in [
        json!({"device_id":"abc","authorized":false}),
        json!({"device_id":"abc","approve_routes":["0.0.0.0/0"]}),
        json!({"device_id":"abc","approve_routes":["::/0"]}),
        json!({"device_id":"../acl","authorized":true}),
        json!({"device_id":"abc","tags":["tag:admin"]}),
    ] {
        assert!(
            plugin
                .call("authorize_or_tag_device", arguments)
                .await
                .is_err()
        );
    }
    assert!(server.received_requests().await.unwrap().is_empty());
    Mock::given(method("GET"))
        .and(path("/api/v2/tailnet/-/devices"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "devices":[{"id":"shared","isExternal":true}]
        })))
        .expect(2)
        .mount(&server)
        .await;
    for id in ["other-tailnet", "shared"] {
        assert!(
            plugin
                .call(
                    "authorize_or_tag_device",
                    json!({"device_id":id,"authorized":true})
                )
                .await
                .is_err()
        );
    }
    Mock::given(method("GET"))
        .and(path("/api/v2/tailnet/-/keys/token1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"id":"token1","keyType":"api"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v2/tailnet/-/keys/auth1"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"id":"auth1","keyType":"auth"})),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("DELETE"))
        .and(path("/api/v2/tailnet/-/keys/auth1"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        plugin
            .call("revoke_or_disable_key", json!({"key_id":"token1"}))
            .await
            .is_err()
    );
    plugin
        .call("revoke_or_disable_key", json!({"key_id":"auth1"}))
        .await
        .unwrap();
    assert_eq!(server.received_requests().await.unwrap().len(), 5);
}

#[tokio::test]
async fn offline_and_expiry_deltas_reject_cross_filter_cursors() {
    let server = MockServer::start().await;
    let changed = Arc::new(AtomicUsize::new(0));
    let fixture = changed.clone();
    let soon =
        devices::format_timestamp(OffsetDateTime::now_utc() + time::Duration::days(2)).unwrap();
    Mock::given(method("GET")).and(path("/api/v2/tailnet/-/devices"))
        .respond_with(move |_: &wiremock::Request| {
            let after = fixture.load(Ordering::SeqCst) > 0;
            ResponseTemplate::new(200).set_body_json(json!({"devices":[{
                "id":"d1","hostname":"Router","tags":["tag:important"],"connectedToControl":!after,
                "lastSeen":"2024-01-01T00:00:00Z","expires":if after { soon.as_str() } else { "2099-01-01T00:00:00Z" }
            }]}))
        }).mount(&server).await;
    let mesh = mesh(
        &server,
        Dialect::Tailscale,
        Auth::Key("synthetic".into()),
        false,
    );
    let offline = json!({"tag":"tag:important","hostnames":["router"],"offline_minutes":5});
    let expiry = json!({"within_days":10});
    let before_offline = mesh
        .poll_events("device.offline", &offline, None, None, 1)
        .await
        .unwrap();
    let before_expiry = mesh
        .poll_events("device.key_expiring_soon", &expiry, None, None, 1)
        .await
        .unwrap();
    changed.store(1, Ordering::SeqCst);
    let page = mesh
        .poll_events(
            "device.offline",
            &offline,
            before_offline.cursor.as_deref(),
            None,
            1,
        )
        .await
        .unwrap();
    assert_eq!(page.events[0].data["condition"], "offline");
    let soon = mesh
        .poll_events(
            "device.key_expiring_soon",
            &expiry,
            before_expiry.cursor.as_deref(),
            None,
            1,
        )
        .await
        .unwrap();
    assert_eq!(soon.events[0].data["condition"], "key_expiry");
    assert!(
        mesh.poll_events(
            "device.offline",
            &json!({"offline_minutes":20}),
            page.cursor.as_deref(),
            None,
            1
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn headscale_dns_policy_and_local_status_are_projected() {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::UnixListener,
    };

    let server = MockServer::start().await;
    let mut mesh = mesh(
        &server,
        Dialect::Headscale,
        Auth::Key("synthetic".into()),
        false,
    );
    let directory = tempfile::tempdir().unwrap();
    let snapshot = directory.path().join("dns.json");
    std::fs::write(
        &snapshot,
        json!({
            "preferences":{"magicDNS":true}, "searchPaths":["example.net"],
            "splitDNS":{"example.net":[{"address":"10.0.0.53"}]},
            "nameservers":["https://user:secret@example.net/dns-CREDENTIAL?q=KEY"]
        })
        .to_string(),
    )
    .unwrap();
    mesh.dns_snapshot = Some(snapshot);
    Mock::given(method("GET")).and(path("/api/v1/policy"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "policy": "{ // Comment\n \"tagOwners\":{\"tag:router\":[\"hidden@example.net\"]},\"ssh\":[{\"action\":\"check\",\"users\":[\"hidden-user\"]}], }"
        }))).expect(1).mount(&server).await;
    let summary = mesh
        .call("get_dns_and_acl_summary", json!({}))
        .await
        .unwrap();
    assert_eq!(summary["dns"]["magic_dns"], true);
    assert_eq!(
        summary["dns"]["split_dns"]["example.net"],
        json!(["10.0.0.53"])
    );
    assert_eq!(
        summary["dns"]["nameservers"],
        json!(["https://example.net"])
    );
    assert_eq!(summary["acl"]["tags"], json!(["tag:router"]));
    assert_eq!(summary["acl"]["ssh_actions"]["check"], 1);
    assert!(!summary.to_string().contains("hidden"));

    Mock::given(method("GET"))
        .and(path("/api/v1/node"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "nodes":[{"id":"8","name":"target","ipAddresses":["100.64.0.8"],"online":true,
                "availableRoutes":[],"approvedRoutes":[]}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let socket = directory.path().join("local.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    mesh.local = Some(client_builder().unix_socket(socket).build().unwrap());
    let local = tokio::spawn(async move {
        let (mut connection, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(connection.read_u8().await.unwrap());
        }
        assert!(request.starts_with(b"GET /localapi/v0/status "));
        let body = json!({"Peer":{"nodekey:never-output":{
            "TailscaleIPs":["100.64.0.8"],"Relay":"lhr","OS":"linux","Online":true,
            "CurAddr":"192.0.2.1:12345"
        }}})
        .to_string();
        connection.write_all(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
        ).as_bytes()).await.unwrap();
    });
    let inspected = mesh
        .call(
            "inspect_device_and_routes",
            json!({"device_id_or_name":"target"}),
        )
        .await
        .unwrap();
    local.await.unwrap();
    assert_eq!(inspected["local_connectivity"]["derp"], "lhr");
    assert_eq!(inspected["local_connectivity"]["direct"], true);
    assert_eq!(inspected["os"], "linux");
    assert!(!inspected.to_string().contains("192.0.2.1"));
}

#[tokio::test]
async fn legacy_headscale_preauth_key_uses_verified_owner_and_secret() {
    let server = MockServer::start().await;
    let mut mesh = mesh(
        &server,
        Dialect::Headscale,
        Auth::Key("synthetic".into()),
        true,
    );
    mesh.legacy_key_user = Some("home".into());
    Mock::given(method("GET")).and(path("/api/v1/preauthkey")).and(query_param("user", "home"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"preAuthKeys":[
            {"id":"3","user":"home","key":"mock-secret"}, {"id":"4","user":"other","key":"restricted"}
        ]}))).expect(2).mount(&server).await;
    Mock::given(method("POST"))
        .and(path("/api/v1/preauthkey/expire"))
        .and(body_json(json!({"user":"home", "key":"mock-secret"})))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;
    assert!(
        mesh.call("revoke_or_disable_key", json!({"key_id":"4"}))
            .await
            .is_err()
    );
    let result = mesh
        .call("revoke_or_disable_key", json!({"key_id":"3"}))
        .await
        .unwrap();
    assert!(!result.to_string().contains("mock-secret"));
}
