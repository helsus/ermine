# Monitor Ermine with Prometheus

To print the metrics, run `sudo ermine metrics`. For another instance, add `--instance N`.

## Scrape metrics over HTTP

The HTTP listener is off by default and doesn't use TLS.

1. Add the [option](commands.md#options-of-ermine-up) `--metrics-listen` with an address of the device, such as its tailnet address:

   ```sh
   sudo ermine up --metrics-listen 100.101.102.103:5252
   ```

1. In your tailnet policy, let the scraper reach this TCP port.

1. From the scraper, check the endpoint:

   ```sh
   curl http://100.101.102.103:5252/metrics
   ```

Ermine accepts requests from loopback, the LAN, and the tailnet. It refuses requests from any interface with a default route, even from private addresses, and counts them in `ermine_dropped_packets_total{reason="source-refused"}`.

In the URL, use an address, the full tailnet name of the device, or a name without a dot. Ermine refuses other names.

## Traffic, health, and routes

Dashboards that use only the following `tailscaled` metrics also work with Ermine. The notes show what differs from [Tailscale client metrics](https://tailscale.com/docs/reference/tailscale-client-metrics):

- `tailscaled_inbound_bytes_total`, `tailscaled_outbound_bytes_total`
- `tailscaled_inbound_packets_total`, `tailscaled_outbound_packets_total`: `path` is only `udp` (direct and peer relay) or `derp`.
- `tailscaled_inbound_dropped_packets_total`, `tailscaled_outbound_dropped_packets_total`: `reason` is only `acl` (inbound only) or `error`.
- `tailscaled_health_messages`: to read the messages, run `ermine status`.
- `tailscaled_home_derp_region_id`: 0 if there is no home region.
- `tailscaled_advertised_routes`, `tailscaled_approved_routes`
- `tailscaled_primary_routes`: number of routes that this device serves as the primary router.

## Daemon and peers

| Metric | Description |
| --- | --- |
| `ermine_build_info` | Version, architecture, and features. |
| `ermine_start_time_seconds`, `ermine_uptime_seconds` | Start time and uptime. |
| `ermine_backend_state` | 1 for the current `state`. |
| `ermine_control_connected`, `ermine_derp_home_connected` | Whether the control server and the home relay are connected. |
| `ermine_derp_home_region` | ID of the home DERP region, with its code as a label. |
| `ermine_peers` | Peers by `path`: `direct`, `peer-relay`, `derp`, or `none`. |
| `ermine_peers_post_quantum` | Peers by handshake `state`: `hybrid`, `classical`, or `blocked`. |
| `ermine_peer_rx_bytes_total`, `ermine_peer_tx_bytes_total` | Bytes by `peer`. |
| `ermine_peer_last_handshake_age_seconds` | Time since the last handshake, by `peer`. |
| `ermine_metrics_peers_truncated` | Peers without `ermine_peer_*` metrics. Only the 64 busiest peers have them. |
| `ermine_dropped_packets_total` | Dropped packets by `reason`. `tun-queue`: the kernel dropped them before Ermine read them. `no-ipv6`: Ermine refused them because the exit node has no working IPv6. |
| `ermine_codel_marked_packets_total` | Packets marked as congested (ECN) instead of dropped. |
| `ermine_netcheck_udp`, `ermine_netcheck_ipv4`, `ermine_netcheck_ipv6` | Results of the last network check. |
| `ermine_log_events_total` | Log lines by `level`. |
| `ermine_state_writes_total` | Writes to permanent storage by `file`. |
| `ermine_spin_throttles_total` | Times that Ermine slowed down a busy control thread, by `thread`. |

The `peer` label is the short name of the peer, or the full name of a shared peer. If two names are the same, Ermine adds the address, such as `nas@100.64.0.7`.

## DNS

| Metric | Description |
| --- | --- |
| `ermine_dns_queries_total` | Queries by `result`: `local`, `cached`, `stale`, `forwarded`, or `failed`. |
| `ermine_dns_exit_client_queries_total` | Queries from the clients of this exit node by `result`: `taken` or `denied`. |
| `ermine_dns_upstream_events_total` | Resolver events by `event`: `failed`, `hedged` (a second resolver was asked early), or `prefetched`. |

Failed queries and failed resolver events have a `reason`:

| Failure | Reason | Description |
| --- | --- | --- |
| Query | `upstream-error` | The resolvers returned an error. |
| Query | `no-answer` | No resolver answered. |
| Query | `refused` | The query was malformed or unsupported, no resolver was set for it, or too many queries were waiting. |
| Query | `dropped` | Ermine dropped a waiting query under load or at shutdown. |
| Resolver | `timeout` | A resolver didn't answer in time. |
| Resolver | `doh` | A DNS over HTTPS or DNS over TLS exchange failed. |
| Resolver | `lost` | Another resolver, asked later, answered first. |

## Keenetic

| Metric | Description |
| --- | --- |
| `ermine_keenetic_exits`, `ermine_keenetic_exits_up` | Exit nodes in the web UI, and the number that are up. |
| `ermine_keenetic_ui_state` | 1 for the current `state` of the web UI integration: `pending`, `ok`, or `failed`. |
| `ermine_ndm_requests_total` | Commands to the router's network manager, by `command`. |
| `ermine_ndm_job_turns_total` | Runs of Ermine's background jobs for the router, by `job`. |
| `ermine_events_total` | Events that started these jobs, by `source`. |
| `ermine_helper_rpcs_total` | Requests to the network helper. |
