# Set up routes, exit nodes, and DNS

This guide uses [options of `ermine up`](commands.md#options-of-ermine-up). With the [systemd unit](servers.md), add them to `ERMINE_ARGS` in `/etc/ermine/server.env`, and then run `sudo systemctl restart ermine-server`. On a router, see [Use Ermine on Keenetic](keenetic.md) instead.

## Share a network with the tailnet

1. Advertise the network:

   ```sh
   sudo ermine up --advertise-routes 192.168.10.0/24
   ```

1. Approve the route in [Tailscale](https://tailscale.com/docs/features/subnet-routers#enable-subnet-routes-from-the-admin-console) or [Headscale](https://headscale.net/stable/ref/routes/#enable-the-subnet-router-on-the-control-server). In Headscale, the new list replaces the earlier one, so include the routes that you approved before.

Hosts in the network see this device's address. To show them the peers' addresses, add `--snat-subnet-routes=no`, and give the network a route to `100.64.0.0/10` through this device.

## Reach the tailnet from a LAN

To let LAN hosts reach peers and their networks, make this device the gateway of the hosts, and run the following:

```sh
sudo ermine up --snat-lan
```

Peers see this device's address, so every host gets the device's access in your tailnet policy. On an interface with a default route, this works only for hosts with a private address: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, or `fc00::/7`.

## Offer an exit node

1. Advertise the exit node:

   ```sh
   sudo ermine up --advertise-exit-node
   ```

1. Approve the exit node in [Tailscale](https://tailscale.com/docs/features/exit-nodes/configure#allow-the-exit-node-from-the-admin-console) or [Headscale](https://headscale.net/stable/ref/routes/#enable-the-exit-node-on-the-control-server). In Headscale, also include the routes that you approved before.

An exit node answers the DNS queries of its clients with the resolvers that it uses itself: with `--accept-dns` the tailnet's, otherwise the device's own.

An exit node carries only internet traffic. The traffic follows the routes and rules of the device, like the traffic of its other clients, so routes through a VPN also work. Ermine blocks traffic to private, link-local, and multicast ranges, and to the device's own networks. To share one of these networks, [advertise it](#share-a-network-with-the-tailnet).

## IP forwarding

To forward traffic, Ermine turns on `net.ipv4.ip_forward`. To forward IPv6, it also turns on `net.ipv6.conf.all.forwarding`, and sets `accept_ra=2` on interfaces that accept router advertisements. These options stay on after Ermine stops, until the next reboot. Ermine also sets `rp_filter` to 2 where strict checks would drop packets, and restores it when it stops.

To manage them yourself, use `--sysctls external`, which the systemd unit already includes, and [set the kernel options](servers.md#set-kernel-options).

## Use an exit node

Replace `NAME` with the machine name or address of the exit node. If it's shared from another tailnet, use its full name:

```sh
sudo ermine up --exit-node NAME --exit-node-allow-lan
```

Without `--exit-node-allow-lan`, traffic to local networks also goes to the exit node.

With `--accept-dns`, DNS queries go to the exit node if your tailnet has no name server for the name. If the exit node doesn't offer DNS, they go to this device's original resolvers.

If the exit node is unreachable, Ermine blocks internet traffic instead of using the WAN. If the exit node has no working IPv6, Ermine refuses new IPv6 connections, so programs switch to IPv4.

> [!WARNING]
> - The block works only while Ermine runs. After a stop, and during a restart or an upgrade, traffic uses the WAN.
> - Connections from the internet to this device, such as SSH, stop working. To keep access to a remote server, first connect through the tailnet.
> - Programs that bind to the WAN interface can bypass the exit node. For example, `systemd-resolved` does this if a link has its own DNS servers.

On a kernel without `CONFIG_IPV6_MULTIPLE_TABLES`, Ermine blocks IPv6 internet traffic while it uses an exit node.

## Offer a peer relay

A [peer relay](https://tailscale.com/docs/features/peer-relay) carries traffic between two peers that can't connect directly.

1. Allow a free UDP port in your firewall, and start the relay on it:

   ```sh
   sudo ermine up --relay-server-port 40000
   ```

1. In your tailnet policy, [grant `tailscale.com/cap/relay`](https://tailscale.com/docs/features/peer-relay#step-2-create-a-peer-relay-policy) on this device to the peers that can use it.

## Resolve tailnet names

To use [MagicDNS](https://tailscale.com/docs/features/magicdns), run the following:

```sh
sudo ermine up --accept-dns
```

Ermine answers at `100.100.100.100` and makes that address the only name server in `/etc/resolv.conf`. It restores the file when it stops, and after a crash when it starts again. With the systemd unit, `--accept-dns` doesn't work. Instead, [use `systemd-resolved`](servers.md#resolve-tailnet-names).

If the `hosts` line in `/etc/nsswitch.conf` contains `resolve`, as on Fedora, most programs ask `systemd-resolved` and don't find tailnet names. To fix this, remove `resolve [!UNAVAIL=return]` from the line.

To also answer on another address, add `--dns-listen ADDR:PORT`. On port 53, don't use `0.0.0.0`: `100.100.100.100` needs that port. Ermine refuses queries from the WAN.

If MagicDNS is off for the tailnet, only full tailnet names resolve, not short ones. To also resolve names to IPv6 addresses, set the `magicdns-aaaa` node attribute in your tailnet policy.

Ermine forwards other names to the resolvers from the control server. The protocol depends on the resolver:

| Resolver | Protocol |
| --- | --- |
| `IP[:PORT]` | UDP, or TCP after a truncated answer |
| `https://...` | DNS over HTTPS |
| `tls://...` | DNS over TLS |
| `http://...` with a tailnet address | DNS over HTTP, inside the tunnel |
| Address of a known public provider | DNS over HTTPS, and plain DNS if that fails or is slow. For the IPv6 addresses of a NextDNS profile, only DNS over HTTPS |

If all resolvers fail, Ermine serves expired answers for up to a day.

## Request tags

To ask for tags when the device registers, run the following:

```sh
sudo ermine up --advertise-tags tag:router,tag:home
```

Your tailnet policy must let you [own these tags](https://tailscale.com/docs/features/tags#define-tag-owners). To change the tags of a registered device, use [Tailscale](https://tailscale.com/docs/features/tags#apply-a-tag-to-a-device-in-the-admin-console) or [Headscale](https://headscale.net/stable/ref/tags/#manage-tags-for-a-node).

## Join several tailnets

To join another tailnet from the same host, start a second daemon with its own `--state`. With the systemd unit, [add a second unit](servers.md#run-a-second-daemon) instead.

Ermine uses the first free instance number, and skips 0 if `tailscaled` runs on the host. Later starts with the same state file keep the number if it's free. To choose the number, add `--instance N`, from 0 to 15.

| Resource | Instance 0 | Instance `N` |
| --- | --- | --- |
| Interface | `ermine0` | `ermineN` |
| Routing table | 52 | 5200 + `N` |
| UDP port | 41641 | 41641 + `N` |
| Socket | `/run/ermine/ermine.sock` | `/run/ermine/N/ermine.sock` |
| MagicDNS address | `100.100.100.100` | Tailnet address of the instance |

Only instance 0 changes `/etc/resolv.conf`. With `--accept-dns` on another instance, send your queries to its MagicDNS address.

If the networks of two instances overlap, the lower number wins. To query an instance, run `sudo ermine status --instance N`.

## Check the firewall rules

To show the rules, run `sudo nft list ruleset` or `sudo iptables-save`. Ermine restores missing rules within a minute.

Ermine uses iptables on Keenetic, on hosts without nftables, and on hosts that have iptables rules. On other hosts, it uses nftables. To choose the backend, set `ERMINE_FIREWALL` to `nft` or `iptables`. The systemd unit always uses nftables.

If a host has iptables rules and also an nftables input or forward chain of its own, the backend depends on the iptables variant:

- **iptables-nft:** Ermine uses nftables. `iptables -S` and `iptables-save` then can't list the tables that Ermine adds rules to.
- **Legacy iptables:** Ermine uses iptables. If the nftables chain drops tunnel traffic, allow the tunnel interface in it. If the legacy rules drop nothing, you can set `ERMINE_FIREWALL=nft` instead.
