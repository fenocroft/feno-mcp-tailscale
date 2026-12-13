# feno-mcp-tailscale

A host-side stdio MCP server for Tailscale SaaS API v2 and Headscale v0.23+. It inspects devices, DNS, access policy, and advertised routes, and publishes SEP-3415 device events.

## Build and configure

```sh
CARGO_BUILD_JOBS=3 cargo test --locked
CARGO_BUILD_JOBS=3 cargo build --release --locked
./target/release/feno-mcp-tailscale --tools-json
```

The schema export needs no configuration or backend. CI checks the SDK's 780-token tool budget and builds a static Linux musl binary with rustls. The shared release workflow builds native x86_64 and aarch64 packages and can update the existing `tailscale` catalog entry after a tagged release.

| Environment variable | Meaning |
| --- | --- |
| `TAILSCALE_DIALECT` | `tailscale` (default) or `headscale`. |
| `TAILSCALE_TAILNET` | SaaS tailnet name or ID; defaults to `-` (credential's tailnet). |
| `TAILSCALE_API_KEY` | SaaS API access token. Use either this or the OAuth pair. |
| `TAILSCALE_OAUTH_CLIENT_ID`, `TAILSCALE_OAUTH_CLIENT_SECRET` | OAuth client credentials. Access tokens are cached, refreshed before expiry, and refreshed once on HTTP 401. |
| `HEADSCALE_URL`, `HEADSCALE_API_KEY` | Required for Headscale. Set the HTTPS server URL without `/api/v1` and a Headscale API key. |
| `HEADSCALE_CA_CERT_PATH` | Optional PEM CA bundle for a private Headscale CA. TLS still verifies the server name and certificate. |
| `HEADSCALE_PREAUTH_USER` | Required for pre-auth key expiry on Headscale v0.23–0.27. Set the exact owner name for v0.23–0.25 or the numeric **user ID** (not the login name or key ID) for v0.26–0.27, including v0.27.1. Omit for v0.28+, which uses ID-only expiry. |
| `HEADSCALE_DNS_SNAPSHOT` | Optional path to an operator-maintained JSON projection of Headscale DNS settings. Omit for `dns: null`. See below. |
| `TAILSCALE_LOCAL_SOCKET` | Optional readable Unix socket, e.g. `/var/run/tailscale/tailscaled.sock`. Uses tailscaled's read-only status JSON; no subprocess is needed. |
| `TAILSCALE_ALLOW_MUTATIONS` | `true` enables the two write tools. Default `false`. Configure `fenod` `require_approval` before enabling. |
| `TAILSCALE_CURSOR_KEY` | Optional stable random secret of at least 32 bytes. If unset, event cursors are only valid in the current plugin process. |

Prefer scoped SaaS OAuth credentials: device inventory needs `devices:core:read`, with `policy_file:read` for policy inspection and DNS access for the DNS tool. Approval uses `devices:core` and `devices:routes`; key revocation uses `auth_keys`. Headscale API keys grant broad control; keep the plugin and its credentials on the host.

Example SaaS OAuth configuration (merge the agent tables into an existing agent):

```toml
[mcp_plugins.tailscale]
transport = "stdio"
command = "/usr/bin/feno-mcp-tailscale"
env_passthrough = ["TAILSCALE_TAILNET", "TAILSCALE_LOCAL_SOCKET", "TAILSCALE_ALLOW_MUTATIONS"]
call_timeout_ms = 90000
max_output_bytes = 65536

[mcp_plugins.tailscale.env_from_host]
TAILSCALE_OAUTH_CLIENT_ID = "FENO_TAILSCALE_CLIENT_ID"
TAILSCALE_OAUTH_CLIENT_SECRET = "FENO_TAILSCALE_CLIENT_SECRET"
# TAILSCALE_CURSOR_KEY = "FENO_TAILSCALE_CURSOR_KEY"

[[agents.mcp]]
plugin = "tailscale"
expose_tools = ["list_devices", "inspect_device_and_routes", "get_dns_and_acl_summary", "authorize_or_tag_device", "revoke_or_disable_key"]
readonly_tools = ["list_devices", "inspect_device_and_routes", "get_dns_and_acl_summary"]

[agents.policy]
require_approval = ["mcp.tailscale.authorize_or_tag_device", "mcp.tailscale.revoke_or_disable_key"]

[[agents.mcp_events]]
plugin = "tailscale"
event = "device.offline"
arguments = { tag = "tag:router", offline_minutes = 5 }
delivery = "poll"
max_run_mode = "readonly"
```

For Headscale, pass `TAILSCALE_DIALECT=headscale` and the Headscale URL through the host configuration and map `HEADSCALE_API_KEY` with `env_from_host` instead of the OAuth pair. `fenod` is the approval authority and must be the trusted stdio caller. For read-only use, omit the write tools from `expose_tools` and keep the write switch disabled.

## Tools

| Tool | Inputs and result |
| --- | --- |
| `list_devices` | Optional `filter_tag` (exact), `online_only`, and `query` (case-insensitive substring of ID, name, hostname or IP). Returns up to 100 devices with IPs, status, tags, key expiry, advertised/approved routes and exit-node status. |
| `inspect_device_and_routes` | `device_id_or_name`: exact ID or unique name. Returns days until key expiry and, where available, control-plane DERP measurements and matching local peer relay/direct status. Headscale may omit OS, client version and detailed latency. |
| `get_dns_and_acl_summary` | Reads MagicDNS, split DNS, global resolvers and search paths; returns policy tag names and ACL/grant/SSH counts and SSH action totals. |
| `authorize_or_tag_device` | `device_id`, optional `authorized: true` and/or `approve_routes` (up to 32 non-default advertised CIDRs). Tailscale device approval is separate from Tailnet Lock signing. Headscale's API lists registered nodes only: `authorized: true` confirms existing registration; new enrollment is handled in Headscale's native flow. Both dialects support advertised subnet route approval. |
| `revoke_or_disable_key` | `key_id` is a non-secret ID from the administrator's control plane. Tailscale revokes only verified `auth` keys. Headscale v0.23–0.27 lists keys for the configured owner, matches the exact key ID, verifies its owner, and sends the returned key secret only to Headscale's expiry API. The secret is never a tool argument or result. |

There are no ACL/DNS edits, tag changes, device deauthorization, default-route approvals, node-key revocation, or control credential revocation. Route approval preserves routes already approved at the time of the request. The plugin serializes writes in its own process; avoid concurrent route edits by another administrator because the modern APIs replace the route list and offer no compare-and-swap. A device approval followed by route approval, or a batch of legacy Headscale route approvals, can partially succeed. Read back the device state before retrying.

Headscale v0.23–0.25 stores routes separately. When a Headscale node list omits all route fields, the plugin checks the legacy route endpoint; a missing endpoint on v0.26+ means there are no routes in that snapshot. Omitted protobuf booleans such as `online` or legacy route `enabled` are false, and an omitted `approvedRoutes` list is empty.

Headscale doesn't expose server DNS configuration through its REST API. For DNS parity, export the settings to a local JSON file containing only the DNS projection, for example:

```json
{
  "preferences": {"magicDNS": true},
  "nameservers": ["1.1.1.1"],
  "splitDNS": {"home.example": ["192.168.10.53"]},
  "searchPaths": ["home.example"]
}
```

## SEP-3415 events

| Event | Filters and trigger |
| --- | --- |
| `device.offline` | Optional `tag`, `hostnames` (case-insensitive), `offline_minutes` (default 5). Fires once when a matching device is observed offline past the threshold with a known last-seen time. |
| `device.pending_approval` | No filters. Fires for each newly observed unauthorized Tailscale device or newly observed unapproved non-default subnet route on either backend. |
| `device.key_expiring_soon` | Optional `within_days` (default 14). Fires once for each observed device key entering the expiry window. |

`events/poll` and `events/stream` use control-plane snapshots, paced at 30 seconds for push. The first request captures a baseline; inspect current state with the read tools. A condition can fire again after it clears or a key gets a new expiry. Cursors are signed and scoped to the control endpoint and filter. Polling does not reconstruct changes that occurred entirely between observations. A scan over 480 matching active conditions or a cursor older than the requested replay age (at most one hour) can report `truncated`.

Tests use loopback Wiremock responses and synthetic credentials. They exercise the SDK wire contract, OAuth refresh, Headscale route approval across API generations, and restricted mutations without contacting a live mesh or writing to tailscaled.
