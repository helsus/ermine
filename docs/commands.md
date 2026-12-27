# Commands and options

To print the commands and options of your version, run `ermine help` or `ermine help COMMAND`. On a server, run commands that query the daemon, such as `ermine status`, with `sudo`.

## Commands

| Command | Description |
| --- | --- |
| `ermine login` | Register this device, then exit |
| `ermine up` | Run the daemon in the foreground |
| `ermine check` | Check the options of `ermine up`, then exit |
| `ermine status` | Show state, peers, and problems |
| `ermine ip` | Show this device's tailnet addresses |
| `ermine ping IP\|NAME` | Ping a peer over its current path |
| `ermine log` | Show recent log lines, or set the log level |
| `ermine metrics` | [Print Prometheus metrics](metrics.md) |
| `ermine verify SHA256SUMS` | [Check the signature of SHA256SUMS](../SECURITY.md#verify-a-release), and the files next to it |
| `ermine upgrade` | [Install the newest signed Ermine package](keenetic.md#update-ermine) (Keenetic only) |

## Options of `ermine up`

With the [systemd unit](servers.md#install-ermine), add options to `ERMINE_ARGS` in `/etc/ermine/server.env`. On a router, use the [Keenetic settings](#keenetic-settings).

Separate list items with commas.

`ermine check` accepts the same options. `ermine login` accepts them too, except `--state mem:`, but uses only those that `ermine help login` lists.

### Device and login

| Option | Description | Details |
| --- | --- | --- |
| `--server URL` | Control server [default: `https://controlplane.tailscale.com`] | |
| `--auth-key-file PATH` | File with an auth key, readable only by its owner | [Environment variables](#environment-variables) |
| `--hostname NAME` | Device name in the tailnet [default: the system's] | |
| `--advertise-tags TAGS` | Tags to request at login, such as `tag:router,tag:home` | [Request tags](networking.md#request-tags) |

### Features

| Option | Description | Details |
| --- | --- | --- |
| `--accept-dns` | Resolve tailnet names (MagicDNS) | [Resolve tailnet names](networking.md#resolve-tailnet-names) |
| `--advertise-routes CIDRS` | Networks to share with the tailnet, such as `192.168.1.0/24` | [Share a network](networking.md#share-a-network-with-the-tailnet) |
| `--advertise-exit-node` | Offer this device as an exit node | [Offer an exit node](networking.md#offer-an-exit-node) |
| `--exit-node IP\|NAME` | Send internet traffic through this exit node | [Use an exit node](networking.md#use-an-exit-node) |
| `--exit-node-allow-lan` | Keep local networks reachable with `--exit-node` | [Use an exit node](networking.md#use-an-exit-node) |
| `--snat-lan` | Let LAN hosts reach the tailnet through this device's address | [Reach the tailnet from a LAN](networking.md#reach-the-tailnet-from-a-lan) |
| `--snat-subnet-routes` | Hide peers behind this device's address in advertised networks; `=no` turns it off [default: yes] | [Share a network](networking.md#share-a-network-with-the-tailnet) |
| `--relay-server-port PORT` | Act as a peer relay on this UDP port | [Offer a peer relay](networking.md#offer-a-peer-relay) |
| `--keenetic-ui[=NAME]` | Show the tunnel in the web UI and in connection policies, as NAME [default: the tailnet's name] | [Exit nodes for LAN devices](keenetic.md#send-lan-devices-through-an-exit-node) |
| `--keenetic-exits NAMES` | Exit nodes to offer as connections in the web UI, at most 8 | [Exit nodes for LAN devices](keenetic.md#send-lan-devices-through-an-exit-node) |

### Connections

| Option | Description | Details |
| --- | --- | --- |
| `--underlay-interface NAMES` | Connect only through the first usable interface in this list; on Keenetic, you can also use names such as `ISP`, or `wan` | [Choose the WAN](underlay.md#limit-ermine-to-certain-interfaces) |
| `--underlay-exclude NAMES` | Never connect through these interfaces | [Choose the WAN](underlay.md#limit-ermine-to-certain-interfaces) |
| `--underlay-family FAMILY` | any, ipv4, ipv6, prefer-ipv4, or prefer-ipv6 [default: any] | [Choose an address family](underlay.md#choose-an-address-family) |
| `--listen PORT` | UDP port, or 0 for any free port [default: 41641 + instance] | |
| `--endpoint ADDR:PORT` | Public address and port that you forward to this device (repeatable) | [Configure port mapping](underlay.md#configure-port-mapping) |
| `--no-port-mapping` | Do not ask the gateway to forward the UDP port | [Configure port mapping](underlay.md#configure-port-mapping) |
| `--pqc-require[=PEERS]` | Require post-quantum handshakes with all peers, or only with PEERS | [Post-quantum handshakes](transport.md#post-quantum-handshakes) |
| `--bootstrap-dns IPS` | Name servers for control and DERP when the system's fail | [How Ermine finds its servers](underlay.md#how-ermine-finds-its-servers) |
| `--no-bootstrap-fallback` | Use only the system's name servers and `--bootstrap-dns` | [How Ermine finds its servers](underlay.md#how-ermine-finds-its-servers) |
| `--fallback-server IPS` | Addresses of the control server to use if all lookups fail | [How Ermine finds its servers](underlay.md#how-ermine-finds-its-servers) |
| `--ca-file PATH` | CA certificates (PEM) to trust in addition to the system's | |

### System

| Option | Description | Details |
| --- | --- | --- |
| `--state PATH` | File with the private device identity [default: `/var/lib/ermine/state.json`; on Keenetic, `/opt/var/lib/ermine/state.json`]; `mem:` or `mem:NAME` keeps it in memory and leaves the tailnet on stop (not on Keenetic) | [Ephemeral nodes](servers.md#run-an-ephemeral-node) |
| `--tailscaled-state PATH` | Import tailscaled's identity if the `--state` file does not exist | [Keep the identity of tailscaled](servers.md#keep-the-identity-of-tailscaled) |
| `--instance 0..15` | Instance to run or query [default: a free one for up, else 0] | [Join several tailnets](networking.md#join-several-tailnets) |
| `--interface NAME` | TUN interface [default: `ermine<instance>`; on Keenetic, a free opkgtun] | |
| `--socket PATH` | LocalAPI socket [default: `/run/ermine/ermine.sock`, or `/run/ermine/N/ermine.sock` for instance N from 1 up; if `/run` is not in RAM, `/tmp/ermine-UID` replaces `/run/ermine`] | [Access to the socket](servers.md#give-other-services-access-to-the-socket) |
| `--dns-listen ADDR:PORT` | Answer DNS queries from local, LAN, and tailnet clients on this address | [Resolve tailnet names](networking.md#resolve-tailnet-names) |
| `--metrics-listen ADDR:PORT` | Serve `/metrics` to local, LAN, and tailnet clients on this address | [Scrape metrics](metrics.md#scrape-metrics-over-http) |
| `--log TARGET` | stderr or syslog; `ERMINE_LOG_LEVEL` sets the level [default: stderr] | [Environment variables](#environment-variables) |
| `--no-firewall` | Do not install firewall rules | [Check the firewall rules](networking.md#check-the-firewall-rules) |
| `--firewall-scope SCOPE` | shared, or own to use only Ermine's nftables tables (not on Keenetic) [default: shared] | [Configure the firewall](servers.md#configure-the-firewall) |
| `--sysctls MODE` | managed, or external to check kernel options but not change them [default: managed] | [IP forwarding](networking.md#ip-forwarding) |
| `--stats-file PATH` | Write packet counters to this file every second; on a router, use a file in RAM, such as in `/tmp` | |

### Performance

Defaults that aren't listed depend on the hardware. To see them, run `ermine status -v`. For advice, see [Change performance options](performance.md#change-performance-options).

| Option | Description |
| --- | --- |
| `--mtu 1280..1420` | MTU inside the tunnel [default: 1280] |
| `--workers 0..4` | Crypto threads for each direction |
| `--lanes 1..8` | Experimental: parallel packet paths on a server [default: 1] |
| `--socket-buffer BYTES` | UDP buffer size, from 16384 to 67108864 |
| `--offload MODE` | auto, or off to turn off GSO, GRO, and checksum offload [default: auto] |
| `--tun-queue 16..10000` | Packets that can wait in the TUN device |

## Options of other commands

`status`, `ip`, `ping`, `log`, and `metrics` also accept [`--instance` and `--socket`](#system).

| Command | Option | Description |
| --- | --- | --- |
| `ermine status` | `--json` | Print JSON |
| `ermine status` | `--verbose` | Show all details (`-v`) |
| `ermine ip` | `-4` | Show only IPv4 addresses |
| `ermine ip` | `-6` | Show only IPv6 addresses |
| `ermine ping` | `--count N` | Maximum number of pings (`-c`); stops at the first direct reply [default: 10] |
| `ermine log` | `--level LEVEL` | error, warn, info, debug, or a list such as `info,ermine_engine=debug`; does not change routing and firewall logs, which keep `ERMINE_LOG_LEVEL` |
| `ermine upgrade` | `--check` | Show what would be installed |
| `ermine upgrade` | `--channel CHANNEL` | stable or testing [default: testing for a release candidate, else stable] |
| `ermine upgrade` | `--allow-downgrade` | Install the newest version of the channel even if it is older |

## Keenetic settings

These settings in `/opt/etc/ermine.conf` replace options of `ermine up`. The [comments in the file](../deploy/opkg/ermine.conf) describe them.

| Setting | Option |
| --- | --- |
| `SERVER` | `--server` |
| `HOSTNAME` | `--hostname` |
| `WAN` | `--underlay-interface` |
| `LAN_ACCESS` | `--snat-lan` |
| `MAGIC_DNS` | `--accept-dns` |
| `WEB_UI` | `--keenetic-ui` |
| `EXIT_NODES` | `--keenetic-exits` |
| `ADVERTISE_ROUTES` | `--advertise-routes` |
| `ADVERTISE_EXIT_NODE` | `--advertise-exit-node` |
| `ERMINE_ARGS` | All other options |

## Environment variables

Ermine reads these variables at startup. On a router, add them to `/opt/etc/ermine.conf`, with `export` before each one except `ERMINE_LOG` and `ERMINE_LOG_LEVEL`.

| Variable | Description |
| --- | --- |
| `ERMINE_AUTH_KEY` | Auth key, used if `--auth-key-file` isn't set. The file is safer: other processes can read the environment. |
| `ERMINE_LOG` | Log target, used if `--log` isn't set: `stderr` or `syslog`. On a router: `auto`, `syslog`, or `file`. |
| `ERMINE_LOG_LEVEL` | Log level: `error`, `warn`, `info`, or `debug`. To set the level of one module, use a list such as `info,ermine_net=debug`. Useful modules: `ermine_engine::drops`, `ermine_engine::filter`, `ermine_disco::netcheck`, `ermine_disco::portmap`, `ermine_derp`. |
| `ERMINE_FIREWALL` | Firewall backend on a server: `nft` or `iptables`. |
| `SSL_CERT_FILE` | File with the CA certificates (PEM) to trust, instead of the system's. |
| `SSL_CERT_DIR` | Directories with the CA certificates (PEM) to trust, instead of the system's, separated by colons. |
