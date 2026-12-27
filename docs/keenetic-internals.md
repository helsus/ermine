# Keenetic internals

This page describes how Ermine works with `ndm`, the network manager of KeeneticOS. For setup, see [Use Ermine on Keenetic](keenetic.md).

`ndm` owns the configuration, the firewall, and port 53. `ndm` rebuilds the firewall from its own configuration, so Ermine keeps what it can there and restores the rest. Ermine reads from `ndm` only when it starts or stops, after a change, and when you run `ermine status`.

## Connection to ndm

Ermine needs the `ndmc` program, but runs it only if the socket `/var/run/ndm.core.socket` doesn't answer. If a host has neither, Ermine works as on any Linux host and refuses the `--keenetic-*` options.

## Tunnel interface

The web UI shows only the interfaces that `ndm` creates, so Ermine creates its interface through `ndm`:

```text
interface OpkgTunN
interface OpkgTunN ip mtu MTU
interface OpkgTunN ip tcp adjust-mss pmtu
interface OpkgTunN security-level private
interface OpkgTunN up
```

Ermine uses the first free number and records it next to its state file.

When Ermine stops, it leaves its interfaces in place. Those of exit nodes also keep `ip global`, because `ndm` removes an interface without it from all policies. To delete the interfaces, see [Remove Ermine](keenetic.md#remove-ermine).

| Problem | Result |
| --- | --- |
| `ndm` can't provide an interface. | Ermine uses a kernel TUN device named `ermine0`, without the web UI features, and reports the reason. |
| `ndm` doesn't answer. | The start fails. The init script retries after 10 to 300 seconds. |
| `ndm` deletes the interface while Ermine runs. | The daemon exits with status 75, and the init script restarts it. |

## MagicDNS

Ermine answers DNS queries at `100.100.100.100:1053`. Another instance `N` answers at its own tailnet address, on port 1053 + `N`. Ermine registers the tailnet domain, split DNS domains, and reverse zones with the router's DNS proxy:

```text
ip name-server 100.100.100.100:1053 tail1234.ts.net on OpkgTun0
```

`ndm` holds up to 64 name servers. Ermine adds at most 32, or fewer if the list is nearly full.

When a WAN goes down, the DNS proxy can lose these lines, although `ndm` still has them. After 10 seconds, Ermine removes the missing lines and adds them again. If that doesn't help, it tries again after growing pauses of up to an hour, and `ermine status` reports the problem.

If you delete one of these lines in the web UI, Ermine doesn't add it again. To undo the deletion, delete the file that `ermine status -v` shows, and then restart Ermine.

## Exit nodes in connection policies

Each exit node has its own interface with its own address from `192.0.2.0/24`, because `ndm` doesn't accept the same address twice. `ndm` masquerades forwarded traffic to this address, and Ermine translates it to the router's tailnet address.

For each policy whose first working connection is an exit node, Ermine adds two rules ahead of those of `ndm`:

```text
98: fwmark M lookup NDM_TABLE suppress_prefixlength 0
99: fwmark M lookup 5300+N
```

If the exit node is a device in your LAN, rules 96 and 97 keep its own traffic out of the exit node. Rules 32000 and 32001 keep packets with the address of an exit interface off the WAN.

If an exit node doesn't answer for 45 seconds, Ermine takes its interface down, and `ndm` moves the policy to the next connection. After repeated failures, Ermine waits up to 5 minutes before it brings the interface up again.

DNS queries from the devices in the policy use the same exit node, [unless the router filters them](keenetic.md#send-lan-devices-through-an-exit-node). Ermine answers them on a separate port for each exit node. If the DNS filter engine is `public`, a DNS profile named `ermineN` sends the queries of registered devices to this port. A firewall rule redirects the queries of other devices, and of all devices if the engine isn't `public` or the router already has 8 profiles, the limit of KeeneticOS.

Tailscale doesn't tell whether an exit node has working IPv6, so Ermine watches the replies:

- If new TCP connections get no IPv6 reply within 3 seconds, Ermine closes IPv6 through the exit node. If IPv6 worked before, two networks must stay silent within a minute.
- While IPv6 is closed, Ermine answers new TCP connections with a reset and other packets with an ICMPv6 error. IPv6 never uses the WAN instead.
- Ermine still sends a few packets to the exit node as a test. The first reply from the internet opens IPv6 again.

An exit node carries at most 4,032 IPv6 connections to one destination. An exit node behind another router in your LAN, two or more hops away, can cause a routing loop.

## Firewall

When an interface or a policy changes, `ndm` rebuilds its firewall, sometimes many times a second, and removes the rules of other programs. Where possible, Ermine uses the configuration of `ndm` instead:

- An access list on the tunnel permits the tailnet address of the router, the DNS address `100.100.100.100`, and the advertised routes. It denies everything else, or only the tailnet range if the router is an exit node. With `LAN_ACCESS` or `--exit-node`, a second list permits traffic from the LAN. An exit node answers the DNS queries of its clients on a TCP port of its tailnet addresses, which the first rule covers.
- On instance 0, `ip nat OpkgTunN` masquerades traffic from the tailnet if the router is an exit node, or if it advertises IPv4 routes without `--snat-subnet-routes=no`.

Ermine adds its own chains for the rest, such as source checks, its UDP ports, IPv6 forwarding, and NAT for LAN traffic that enters the tunnel. After a rebuild, a [hook in `/opt/etc/ndm/netfilter.d`](https://github.com/ndmsystems/packages/wiki/Opkg-Component#ndmnetfilterd) notifies Ermine, which restores the missing rules.

Keep the KeeneticOS setting [`isolate-private`](https://support.keenetic.com/titan/kn-1810/en/22346.html) on, as it is by default. Ermine allows only the traffic that it needs.

## WAN

For how Ermine selects the WAN, see [Choose the WAN](underlay.md). Ermine never offers peers the addresses of guest segments, VPN tunnels without `ip global`, or its own interfaces.
