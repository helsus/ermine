# Compatibility with Tailscale

Ermine uses Tailscale's control protocol (TS2021) with capability version 152, the same as Tailscale 1.106. It's tested with Headscale and Tailscale's hosted service.

## Supported features

- Login with a URL or an auth key, key expiry, and device approval.
- [Ephemeral nodes](servers.md#run-an-ephemeral-node), with `--state mem:`.
- Access rules from ACLs and grants, node attributes, and tags, which a device can also [request itself](networking.md#request-tags).
- Devices [shared](https://tailscale.com/docs/features/sharing) into the tailnet.
- Exit nodes and subnet routes. Several routers can share one subnet.
- 4via6 routes of other devices.
- MagicDNS, split DNS, DNS over HTTPS, and DNS over TLS.
- NAT traversal, DERP, and peer relays, as a client and as a server.
- [Post-quantum handshakes](transport.md#post-quantum-handshakes).
- Tailnet Lock. Ermine checks signatures, and signs only its own keys: at login with a pre-signed auth key, and when it replaces an expired key.
- Application capabilities in grants. Ermine doesn't enforce them, but other apps can read them with `tailscale whois`.

## Unsupported features

- Tailscale SSH, Taildrop, Serve, Funnel, and app connectors. Other devices can list an Ermine exit node as a Taildrop target, but it refuses the files.
- Mullvad exit nodes, and advertising 4via6 routes.
- Updates that the control server starts.
- Network flow logs. Ermine sends no logs to Tailscale.
- The `randomizeClientPort` policy setting. To change the port, use `--listen`.

## Limits

| Resource | Limit |
| --- | --- |
| Peers | 1,024 |
| Routes | 1,024 per peer, 16,384 in the network map, and 4,096 installed |
| Endpoints | 32 per peer, of which Ermine tries up to 16 |
| Tags | 64 per peer |
| Access rules | 1 MiB |
| Grants | 256 KiB |
| Network map message | 4 MiB, or 16 MiB uncompressed |

Ermine rejects a network map message over the limit. It ignores other items over a limit, and `ermine status` shows a warning for peers, routes, and access rules.

## Use the Tailscale CLI

The `status`, `ip`, `ping`, `whois`, and `metrics` commands of the [Tailscale CLI](https://tailscale.com/docs/reference/tailscale-cli) work with Ermine's socket:

```sh
sudo tailscale --socket=/run/ermine/ermine.sock status
```

On a router without `/run`, the socket is `/tmp/ermine-0/ermine.sock`.
