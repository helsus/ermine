# Choose the WAN

The *underlay* is the internet connection that Ermine uses to reach peers, relays, and the control server. By default, Ermine follows the host's default route.

## Limit Ermine to certain interfaces

List the interfaces in order of preference in the [option](commands.md#options-of-ermine-up) `--underlay-interface`:

```sh
sudo ermine up --underlay-interface eth3,ppp0
```

Ermine uses only the first usable interface: one that's up and has a carrier, an address, and a default route. Partial routes, such as OpenVPN's `0.0.0.0/1`, don't count as a default route.

To exclude interfaces instead, use `--underlay-exclude NAMES`. Ermine then also avoids other VPN tunnels, unless there's no other way out.

On Keenetic, set [`WAN`](keenetic.md#choose-the-wan) instead. It also accepts KeeneticOS names, such as `ISP` or `PPPoE0`, and `wan` for the connection that the router uses. If `WAN` is empty, Ermine avoids other VPN tunnels as well.

## Choose an address family

Use `--underlay-family` with one of these values:

| Value | Description |
| --- | --- |
| `any` | Uses both families. This is the default. |
| `ipv4`, `ipv6` | Uses only this family. |
| `prefer-ipv4`, `prefer-ipv6` | Uses both families and tries this one first. |

## Check the result

To see the selected interface, and why Ermine doesn't use the others, run `sudo ermine status -v`:

```text
underlay eth3, listed 1 of 2, family any
  ppp0       down
```

If no listed interface is usable, Ermine keeps the last one that it used. If it can't select any, the status is `blocked`.

## Configure port mapping

If the WAN interface has no public IPv4 address, Ermine asks the gateway to forward its UDP port with PCP, NAT-PMP, or UPnP. To turn this off, use `--no-port-mapping`. If you forward a port yourself, use `--endpoint ADDR:PORT` with the public address and port.

## How Ermine finds its servers

If DNS on the host doesn't work, Ermine can still find the control server and relays. It tries these sources in order:

1. The system resolver. On Keenetic, if Ermine selects an interface, the name servers of the WAN instead.
1. The servers in `--bootstrap-dns`.
1. Saved addresses that worked before.
1. The DNS service of DERP relays.
1. Cloudflare, Google, and Quad9, and then built-in addresses of Tailscale's control server.

Ermine always checks the TLS certificate of the server. To see which source answered, run `sudo ermine status -v`.

To set the addresses of your control server for this last step, use `--fallback-server`. For Tailscale's control server, they replace the built-in ones.

To stop after `--bootstrap-dns`, use `--no-bootstrap-fallback`.

If DNS goes through an exit node, and your tailnet uses a DNS-over-HTTPS or DNS-over-TLS server that Ermine doesn't know, Ermine looks up the server's name through the exit node. It asks the servers in `--bootstrap-dns` and the public ones. With `--no-bootstrap-fallback`, this works only if you set `--bootstrap-dns`.

## How routing works

Ermine marks its own sockets. If the default route leads into Ermine's own tunnel or doesn't use the interface that Ermine selected, policy rules send the marked packets only to the right interface. Instance 0 uses the mark `0x80000` and rule priorities from 5200 to 5270.
