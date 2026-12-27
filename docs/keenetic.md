# Use Ermine on Keenetic

## Before you begin

You need the following:

- KeeneticOS 5 with the [**Open Package support**](https://support.keenetic.com/titan/kn-1810/en/18481.html) component.
- Entware on internal storage ([mipsel](https://support.keenetic.com/titan/kn-1810/en/18482.html), [aarch64](https://support.keenetic.com/titan/kn-1812/en/18482.html)) or a USB drive ([mipsel](https://support.keenetic.com/titan/kn-1810/en/20980.html), [aarch64](https://support.keenetic.com/titan/kn-1812/en/20980.html)), and SSH access to its shell. The table below lists the architectures. Unless a step names the [KeeneticOS CLI](https://support.keenetic.com/titan/kn-1810/en/18480.html), run the commands in this shell.
- A Tailscale account or a Headscale server.

To find your router's architecture, run `opkg print-architecture`. The output contains one of these names:

| Architecture | Value of `ARCH` | Routers |
| --- | --- | --- |
| `mipsel-3.4` | `mipsel` | Most models, such as Giga KN-1010 |
| `aarch64-3.10` | `aarch64` | Newer models, such as Titan KN-1812 |

Ermine doesn't support `mips-3.4` routers, such as DSL models, Duo, Giga SE, and Ultra SE.

## Install Ermine

> [!WARNING]
> By default, `opkg` downloads packages over HTTP and doesn't verify signatures. These steps use HTTPS for the Ermine feed, but the other feeds stay as they are, so use them only on a network that you trust. To update, use [`ermine upgrade`](#update-ermine), which verifies the signature and ignores the feeds.

1. Let `opkg` download over HTTPS. If `opkg` reports a conflict with `wget-nossl`, first run `opkg remove wget-nossl`.

   ```sh
   opkg update
   opkg install wget-ssl ca-bundle
   ```

1. Add the Ermine feed, and install the package. Replace `ARCH` with the value from the [table](#before-you-begin). This feed starts with version 1.0.0. For a [release candidate](#choose-a-channel), use `https://helsus.github.io/ermine/testing/ARCH` instead:

   ```sh
   mkdir -p /opt/etc/opkg
   echo 'src/gz ermine https://helsus.github.io/ermine/ARCH' > /opt/etc/opkg/ermine.conf
   opkg update
   opkg install ermine
   ```

   To verify the release signature, install from a file instead of the feed: on a computer, download `ermine-keenetic-ARCH.ipk`, `SHA256SUMS`, and `SHA256SUMS.sig` from the [releases](https://github.com/helsus/ermine/releases), and [verify them](../SECURITY.md#verify-a-release). Then copy the package to the router, and run `opkg install ./ermine-keenetic-ARCH.ipk`.

1. If you use Headscale, set `SERVER=https://headscale.example.com` in `/opt/etc/ermine.conf`.

1. Register the router. Open the URL that the command prints, and approve the device:

   ```sh
   /opt/etc/init.d/S99ermine login
   ```

   To use an auth key from [Tailscale](https://tailscale.com/docs/features/access-control/auth-keys) or [Headscale](https://headscale.net/stable/ref/registration/) instead, save it in a file that only root can read, and then run `/opt/etc/init.d/S99ermine login --auth-key-file FILE`. Registration uses the default route, even if you set `WAN`.

1. To start Ermine now and at every boot, set `ENABLED=yes` in `/opt/etc/ermine.conf`, and then run this command:

   ```sh
   /opt/etc/init.d/S99ermine start
   ```

1. Check the connection. Replace `PEER` with the name of another device:

   ```sh
   ermine status
   ermine ping PEER
   ```

LAN access, routes, and exit nodes are off by default.

## Change settings

The settings are in `/opt/etc/ermine.conf`, with [comments](../deploy/opkg/ermine.conf) that describe them. After you change a setting, restart Ermine:

```sh
/opt/etc/init.d/S99ermine restart
```

For [other options](commands.md#options-of-ermine-up), use `ERMINE_ARGS`.

To move the router to another control server or tailnet, do the following:

1. Add a new state file to `ERMINE_ARGS`, such as `--state /opt/var/lib/ermine/new.json`. With the old file, the Tailnet Lock of the old tailnet can block peers in the new one. For another control server, also change `SERVER`.
1. Register the router again, and then restart Ermine, which creates new KeeneticOS connections.
1. In your policies, replace the old connections with the new ones. Then delete the old ones and save the configuration, as in [Remove Ermine](#remove-ermine). Take their numbers from the files next to the old state file.

## Choose the WAN

By default, Ermine reaches peers through the router's default route. To limit it to certain connections, list their KeeneticOS CLI names in [`/opt/etc/ermine.conf`](#change-settings) in order of preference, and then restart Ermine:

```sh
WAN=ISP,UsbLte0
```

If no listed connection is up, Ermine waits. This setting doesn't change the route of LAN traffic. For details, see [Choose the WAN](underlay.md).

## Reach the tailnet from your LAN

In [`/opt/etc/ermine.conf`](#change-settings), set the following, and then restart Ermine:

```sh
LAN_ACCESS=yes
MAGIC_DNS=yes
```

With `LAN_ACCESS`, devices in private segments, such as Home, can reach your peers and the networks that they share. Devices in guest segments can't.

> [!IMPORTANT]
> Peers see this traffic as coming from the router, so your tailnet policy gives every device in a private segment the router's access.

With `MAGIC_DNS`, these devices can use names such as `server.tail1234.ts.net`. Other queries go to your usual DNS servers.

## Share your LAN with the tailnet

1. In [`/opt/etc/ermine.conf`](#change-settings), set your network, and then restart Ermine:

   ```sh
   ADVERTISE_ROUTES=192.168.1.0/24
   ```

1. Approve the route in [Tailscale](https://tailscale.com/docs/features/subnet-routers#enable-subnet-routes-from-the-admin-console) or [Headscale](https://headscale.net/stable/ref/routes/#enable-the-subnet-router-on-the-control-server). In Headscale, the new list replaces the earlier one, so include the routes that you approved before.

LAN devices see this traffic as coming from the router, so they don't need a return route.

## Send LAN devices through an exit node

1. In [`/opt/etc/ermine.conf`](#change-settings), list the machine names of up to eight exit nodes, and then restart Ermine:

   ```sh
   WEB_UI=yes
   EXIT_NODES=berlin,paris
   ```

1. In the web UI, [create a connection policy](https://support.keenetic.com/titan/kn-1810/en/17892.html). Turn on the connection of the exit node, move it to the top, and assign devices to the policy.

> [!IMPORTANT]
> When the exit node is down, devices use the next connection in the policy. If there is none, they lose internet access.

If the router filters a device's DNS, for example with AdGuard DNS or a DNS profile, the device's queries bypass the exit node. To prevent this, turn off the filter. To list these devices, run `ermine status -v`.

Devices in the policy can use IPv6 only if the exit node offers it and the router has `ip6tables` and a kernel with IPv6 NAT. Otherwise, Ermine blocks their IPv6 traffic. Without IPv6 NAT, DNS queries to the router's IPv6 address can also bypass the exit node.

If IPv6 doesn't work on an exit node, Ermine refuses new IPv6 connections within seconds, so apps switch to IPv4. `ermine status -v` then shows `IPv4 only`. When IPv6 works again, Ermine allows it within about a minute.

## Send the whole router through an exit node

In [`/opt/etc/ermine.conf`](#change-settings), set the name of the exit node, and then restart Ermine:

```sh
ERMINE_ARGS="--exit-node berlin"
```

Local networks stay reachable. If the exit node is unreachable, Ermine blocks internet traffic. While Ermine is stopped, traffic uses the WAN. You can't combine `--exit-node` with `EXIT_NODES`.

## Offer the router as an exit node

1. In [`/opt/etc/ermine.conf`](#change-settings), set `ADVERTISE_EXIT_NODE=yes`, and then restart Ermine.
1. Approve the exit node in [Tailscale](https://tailscale.com/docs/features/exit-nodes/configure#allow-the-exit-node-from-the-admin-console) or [Headscale](https://headscale.net/stable/ref/routes/#enable-the-exit-node-on-the-control-server). In Headscale, also include the routes that you approved before.

The router answers the DNS queries of devices that use it as an exit node with its own DNS servers.

The router's firewall treats these devices like the home network: your security levels and firewall rules apply to their internet traffic.

## Update Ermine

Update from the [feed](#install-ermine):

```sh
opkg update
opkg upgrade ermine
```

If Ermine is running, it restarts after three seconds. To check the running version, run `ermine status`. If the restart fails, see [Troubleshoot](#troubleshoot).

`opkg` doesn't check the release signature. To check it, or to update without the feed, run `ermine upgrade` instead. To see the new version without installing it, add `--check`.

### Choose a channel

There are two channels: `stable` has the newest stable release, and `testing` has the newest release of any kind.

- With `opkg`, the URL in `/opt/etc/opkg/ermine.conf` sets the channel: `https://helsus.github.io/ermine/ARCH` for `stable`, or `https://helsus.github.io/ermine/testing/ARCH` for `testing`. Replace `ARCH` with `mipsel` or `aarch64`: to find yours, see [Before you begin](#before-you-begin). After you change the URL, run the commands in [Update Ermine](#update-ermine).
- By default, `ermine upgrade` uses `stable` if a stable release is installed, and `testing` if a release candidate is. To choose a channel, add `--channel stable` or `--channel testing`.

If the newest stable release is older than your release candidate, run `ermine upgrade --channel stable --allow-downgrade` to install it.

### What `ermine upgrade` checks

`ermine upgrade` installs a package only if all of the following are true:

- The release checksums are signed with a key that is built into the installed version.
- The signed checksums are for the version to install, and the package matches them.
- The version is newer than the installed one, unless you use `--allow-downgrade`.

If the newest release has a new signing key, `ermine upgrade` first installs an older release that knows this key. Then run it again.

### Troubleshoot updates

| Problem | Solution |
| --- | --- |
| The certificate is invalid. | Check the router's clock. |
| GitHub answers `HTTP 403` or `HTTP 429`. | Try again in an hour. |
| No newer release has a key that this version knows. | Delete `/opt/etc/opkg/ermine.conf`, so that `opkg` can't take the package from the feed. Then [check](../SECURITY.md#verify-a-release) and [install](#install-ermine) the newest package by hand, and add the feed again. |

## Remove Ermine

1. Remove the package, which also stops Ermine:

   ```sh
   opkg remove ermine
   ```

1. In the web UI, remove Ermine's connections from every policy. A policy with a deleted connection can break the **Connection policies** page.

1. In the KeeneticOS CLI, delete each connection. Replace `N` with its number:

   ```text
   no interface OpkgTunN
   ```

   To find the numbers, read the files in `/opt/var/lib/ermine`. `state.json.ndm` starts with the tunnel's interface, such as `OpkgTun0`. Each line of `state.json.exits` starts with the number of an exit node's connection. If you set `--state`, the files are next to that file and start with its name.

1. In the KeeneticOS CLI, run `system configuration save`. Otherwise, a saved configuration can bring back Ermine's DNS entries after a reboot.

1. To delete the device's identity, delete `/opt/var/lib/ermine`. To delete your settings, delete `/opt/etc/ermine.conf`. To remove the feed, delete `/opt/etc/opkg/ermine.conf`.

## Troubleshoot

To list problems, run `ermine status -v`. To read the log, open the system log in the web UI. The `ermine log` command shows only recent lines and omits those about routing and the firewall.

| Problem | Solution |
| --- | --- |
| Ermine doesn't start. | To print invalid settings, run `/opt/etc/init.d/S99ermine restart`. If it prints nothing, read the system log and `/tmp/ermine.log`. |
| The router registers again after a reboot. | Remove `--state` from `ERMINE_ARGS`, or set it to a path in `/opt` or `/storage`. |
| The web UI doesn't show the connection. | Set `WEB_UI=yes`, and check that **Open Package support** is installed. |
| A LAN device resolves a peer's name but can't connect. | Set `LAN_ACCESS=yes`. |
| A peer answers by address but not by name. | Set `MAGIC_DNS=yes` and use the full name. If `opkg dns-override` is on, `ermine status` lists the domains to forward. |
| Devices in an exit node policy have no internet access. | Check that `ermine status` doesn't show the exit node as `offline`, and that your tailnet policy allows it. |
| Peers connect only through a relay. | In `ermine status -v`, check that the WAN has a public address or that its gateway allows port mapping. |

## What Ermine changes on the router

- Ermine creates one `OpkgTunN` interface, and one more for each exit node in `EXIT_NODES`. They stay after Ermine stops.
- Ermine adds access lists, firewall rules, and DNS entries for the tailnet's domains. For an exit node, it can also add a DNS profile named `ermineN` and assign the devices in your policies to it. When Ermine stops, it removes all of these.
- Ermine changes only the running configuration, and never your policies. When you change a setting in the web UI, KeeneticOS saves the running configuration, including Ermine's part.
- Ermine writes to flash only when saved data, such as its identity, changes.

For details, see [Keenetic internals](keenetic-internals.md).

## Limitations

- The init script starts one instance. To [join several tailnets](networking.md#join-several-tailnets), start the others yourself.
- [Ephemeral nodes](servers.md#run-an-ephemeral-node) aren't supported.
