# Run Ermine on a Linux server

Run Ermine as a systemd service, alone or in place of `tailscaled`.

## Before you begin

You need `sudo` and Linux 4.9 or later. The release binary is for `x86_64` and needs glibc 2.35 or later, as in Ubuntu 22.04. For `aarch64`, you build the binary yourself.

> [!WARNING]
> The systemd unit stops `tailscaled`, which closes connections through the tailnet. First connect to the server another way. Tailscale SSH doesn't work with Ermine. To keep `tailscaled` running, [run Ermine as a second daemon](#run-a-second-daemon).

## Install Ermine

1. In an empty directory, download the binary, the systemd unit, and their signed checksums. Replace `VERSION` with a version from the [releases](https://github.com/helsus/ermine/releases), without the `v`, such as `1.0.0-rc.1`:

   ```sh
   curl -fL --remote-name-all https://github.com/helsus/ermine/releases/download/vVERSION/{ermine-x86_64,ermine-server.service,SHA256SUMS,SHA256SUMS.sig}
   ```

1. [Verify the files](../SECURITY.md#verify-a-release). For `aarch64`, clone the repository, check out the tag `vVERSION`, [build the server binary](build.md#build), and use `target/release/ermine` in the next step.

1. Install the binary and the unit, and create a user:

   ```sh
   sudo install -m 0755 ermine-x86_64 /usr/local/bin/ermine
   sudo install -m 0644 ermine-server.service /etc/systemd/system/
   sudo useradd --system --user-group --shell /usr/sbin/nologin ermine
   sudo install -d -m 0750 /etc/ermine
   ```

1. Create `/etc/ermine/server.env` with your control server and [options](networking.md). This example offers the server as an exit node:

   ```sh
   ERMINE_SERVER=https://controlplane.tailscale.com
   ERMINE_ARGS=--advertise-exit-node
   ```

   An exit node also needs [kernel options](#set-kernel-options), and rules in the [host firewall](#configure-the-firewall) if the server has one.

1. If `tailscaled` runs on this server, keep it from starting at boot:

   ```sh
   sudo systemctl disable tailscaled
   ```

   To keep its name and addresses, [import its identity](#keep-the-identity-of-tailscaled) and skip the next step.

1. Start the service, and then open the URL from the log:

   ```sh
   sudo systemctl enable --now --no-block ermine-server
   sudo journalctl -fu ermine-server
   ```

Note the following about the unit:

- The interface is `ermine0`. To keep firewall rules for `tailscale0`, add `--interface tailscale0` to `ERMINE_ARGS`.
- Ermine runs as the user `ermine` with only `CAP_NET_ADMIN` and `CAP_NET_RAW`. It can't change DNS settings, so instead of `--accept-dns`, [use `systemd-resolved`](#resolve-tailnet-names).
- Port mapping is off.
- To change an option that the unit sets, replace `ExecStart` with `sudo systemctl edit ermine-server`, as in [Keep the identity of tailscaled](#keep-the-identity-of-tailscaled). You can't repeat the option in `ERMINE_ARGS`.
- To move to another control server or tailnet, also add a new state file to `ERMINE_ARGS`, such as `--state /var/lib/ermine/new.json`. With the old file, the Tailnet Lock of the old tailnet can block peers in the new one.

## Set kernel options

The unit doesn't change kernel options. Set the options for your role in a file in `/etc/sysctl.d/`, and then run `sudo sysctl --system`:

| Role | Required options |
| --- | --- |
| Exit node, IPv4 subnet router, or LAN gateway (`--snat-lan`) | `net.ipv4.ip_forward=1`, and `rp_filter` set to 0 or 2 on `all` and on the tunnel |
| IPv6 subnet router, or exit node or LAN gateway that carries IPv6 | `net.ipv6.conf.all.forwarding=1` |
| Client of an exit node | `rp_filter` set to 0 or 2 on `all` and on every interface except the tunnel |

If the WAN interface uses router advertisements, set [`net.ipv6.conf.WAN.accept_ra=2`](https://docs.kernel.org/networking/ip-sysctl.html#proc-sys-net-ipv6-variables), where `WAN` is its name, before you turn on IPv6 forwarding. Otherwise, the server loses its IPv6 default route.

If a required option is missing, `sudo ermine status` shows a warning. For IPv6 forwarding on an exit node or a LAN gateway, only the log shows it.

## Configure the firewall

The unit uses `--firewall-scope own`: Ermine adds rules only to its own nftables tables, `ip ermine` and `ip6 ermine`, which can't override a drop rule in another table. If the server runs firewalld, UFW, or Docker, run the commands for it to accept traffic from the tailnet and open the UDP port for direct connections.

> [!IMPORTANT]
> With these commands, only your tailnet policy limits which ports peers can reach, and Tailscale's default policy allows everything. To also limit peers on the server, open single ports instead of the interface, for example with `sudo ufw allow in on ermine0 to any port 22 proto tcp`.

### firewalld

```sh
sudo firewall-cmd --permanent --zone=trusted --add-interface=ermine0
sudo firewall-cmd --permanent --add-port=41641/udp
sudo firewall-cmd --reload
```

For a LAN gateway (`--snat-lan`), also run the following. Replace `LAN_NETWORK` with the network of the LAN, such as `192.168.1.0/24`:

```sh
sudo firewall-cmd --permanent --new-policy=lan-to-tailnet
sudo firewall-cmd --permanent --policy=lan-to-tailnet --add-ingress-zone=ANY
sudo firewall-cmd --permanent --policy=lan-to-tailnet --add-egress-zone=trusted
sudo firewall-cmd --permanent --policy=lan-to-tailnet --add-rich-rule='rule family=ipv4 source address=LAN_NETWORK accept'
sudo firewall-cmd --reload
```

For IPv6, add the same rich rule with `family=ipv6` and the IPv6 network. If the LAN interface has its own firewalld zone, use that zone instead of `ANY`.

### UFW

```sh
sudo ufw allow 41641/udp
sudo ufw allow in on ermine0
```

For an exit node or subnet router, also run the following:

```sh
sudo ufw route allow in on ermine0
```

For a LAN gateway (`--snat-lan`), also run the following. Replace `LAN` with the LAN interface:

```sh
sudo ufw route allow in on LAN out on ermine0
```

If `/etc/ufw/sysctl.conf` sets `rp_filter` to 1, change it to 2, and then run `sudo ufw reload`. Otherwise, UFW undoes your [kernel options](#set-kernel-options).

### Docker

On a Docker host, an exit node, subnet router, or LAN gateway also needs `iptables` rules, which last until the next reboot:

```sh
sudo iptables -I DOCKER-USER -i ermine0 -j ACCEPT
sudo iptables -I DOCKER-USER -o ermine0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
```

For a LAN gateway (`--snat-lan`), also run the following. Replace `LAN` with the LAN interface:

```sh
sudo iptables -I DOCKER-USER -i LAN -o ermine0 -j ACCEPT
```

If Docker also manages IPv6, run the same commands with `ip6tables`.

## Update Ermine

1. Download the new version, as in the first step of [Install Ermine](#install-ermine).

1. Check the files with the installed version. Make sure that it prints the version that you want:

   ```sh
   ermine verify SHA256SUMS
   ```

1. Replace the installed files:

   ```sh
   sudo install -m 0755 ermine-x86_64 /usr/local/bin/ermine
   sudo install -m 0644 ermine-server.service /etc/systemd/system/
   ```

   For `aarch64`, check out the tag of the new version, [build](build.md#build) it, and install that binary.

1. If you replaced `ExecStart` with `systemctl edit`, compare it with the one in the new unit. If you [run a second daemon](#run-a-second-daemon), copy the unit again.

1. Restart the service, and the service of any other daemon, such as `ermine-server-1`. This interrupts connections through the tailnet:

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl restart ermine-server
   ```

## Remove Ermine

1. Stop the service, and delete the installed files:

   ```sh
   sudo systemctl disable --now ermine-server
   sudo rm -r /etc/systemd/system/ermine-server.service* /usr/local/bin/ermine
   sudo systemctl daemon-reload
   ```

   This also deletes your changes from `systemctl edit`.

1. To delete the device's identity, delete `/var/lib/ermine`. To delete your settings, delete `/etc/ermine`. To delete the user, run `sudo userdel ermine`. Also delete the file that you added in `/etc/sysctl.d/`.

## Keep the identity of tailscaled

On its first start, Ermine can import the keys of `tailscaled`, so that the server keeps its addresses and Tailnet Lock signature. If `/var/lib/ermine/state.json` exists, Ermine uses that file instead. The state file of `tailscaled` doesn't change. Ermine doesn't import the trusted keys of Tailnet Lock: like a new device, it gets them from the control server on its first start.

> [!WARNING]
> Never run both daemons with the same identity.

1. If `tailscaled` encrypts its state file (`--encrypt-state`), decrypt it: set `--encrypt-state=false` in `FLAGS` in `/etc/default/tailscaled`, and run `sudo systemctl restart tailscaled`.

1. Run `sudo systemctl edit ermine-server` and add the following:

   ```ini
   [Service]
   LoadCredential=tailscaled-state:/var/lib/tailscale/tailscaled.state
   ExecStart=
   ExecStart=/usr/local/bin/ermine up --tailscaled-state ${CREDENTIALS_DIRECTORY}/tailscaled-state OPTIONS
   ```

   Replace `OPTIONS` with everything after `ermine up` in the original `ExecStart`. To see it, run `systemctl cat ermine-server`.

1. Ermine imports only the keys. In `/etc/ermine/server.env`, set the control server of `tailscaled`, and add its other settings, such as advertised routes, as [options](networking.md). If you set a custom hostname, add `--hostname NAME`.

1. Start the service, and check that the name and addresses are the same:

   ```sh
   sudo systemctl disable tailscaled
   sudo systemctl enable --now ermine-server
   sudo ermine status
   ```

1. After the import, undo your changes to the unit:

   ```sh
   sudo systemctl revert ermine-server
   ```

   This also deletes any other changes that you made with `systemctl edit`.

## Resolve tailnet names

With `systemd-resolved`, you can send only tailnet names to Ermine. The output of `resolvectl status` must contain `resolv.conf mode: stub`.

1. In `/etc/ermine/server.env`, add `--dns-listen 127.0.0.1:5354` to `ERMINE_ARGS`.

1. Run `sudo systemctl edit ermine-server` and add the following. Replace `TAILNET_DOMAIN` with the domain of your tailnet, such as `example.ts.net`:

   ```ini
   [Service]
   ExecStartPost=-+resolvectl dns ermine0 127.0.0.1:5354
   ExecStartPost=-+resolvectl domain ermine0 TAILNET_DOMAIN
   ExecStartPost=-+resolvectl default-route ermine0 no
   ```

1. Restart the service, and look up a device. Replace `DEVICE` with its name:

   ```sh
   sudo systemctl restart ermine-server
   resolvectl query DEVICE
   ```

## Run an ephemeral node

An ephemeral node, such as a container, keeps its identity only in memory and leaves the tailnet when Ermine stops.

1. Create a reusable, ephemeral auth key in [Tailscale](https://tailscale.com/docs/features/ephemeral-nodes) or [Headscale](https://headscale.net/stable/ref/registration/). In Headscale, add `--reusable --ephemeral` to `headscale preauthkeys create`, and set `--expiration`.

1. Create a file that only root can read, paste the key into it, and then press Enter and Control+D:

   ```sh
   sudo install -m 0600 /dev/null /etc/ermine/auth-key
   sudo tee /etc/ermine/auth-key > /dev/null
   ```

1. Run `sudo systemctl edit ermine-server` and add the following. Replace `OPTIONS` as in [Keep the identity of tailscaled](#keep-the-identity-of-tailscaled):

   ```ini
   [Service]
   LoadCredential=auth-key:/etc/ermine/auth-key
   ExecStart=
   ExecStart=/usr/local/bin/ermine up --state mem: --auth-key-file ${CREDENTIALS_DIRECTORY}/auth-key OPTIONS
   ```

1. Run `sudo systemctl restart ermine-server`.

Every start registers a new node and needs a valid auth key.

To run several ephemeral daemons on one host, [add a unit](#run-a-second-daemon) for each, and give each a name: `--state mem:NAME`.

In Docker or Podman, start the container with `--cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun --tmpfs /run`.

## Run a second daemon

To [join another tailnet](networking.md#join-several-tailnets), run instance 1 from a copy of the unit. If Ermine isn't installed yet, first do steps 1 to 3 of [Install Ermine](#install-ermine).

1. Create `/etc/ermine/server-1.env` with the control server, options, and a separate state file:

   ```sh
   ERMINE_SERVER=https://controlplane.tailscale.com
   ERMINE_ARGS=--state /var/lib/ermine/state-1.json
   ```

1. Copy the unit:

   ```sh
   cd /etc/systemd/system
   sed 's/--instance 0/--instance 1/; s/server\.env/server-1.env/' ermine-server.service | sudo tee ermine-server-1.service > /dev/null
   ```

   To run it beside `tailscaled`, delete the `Conflicts` line from the copy.

1. [Configure the firewall](#configure-the-firewall) for the interface `ermine1` and UDP port 41642.

1. Start the service, and then open the URL from the log:

   ```sh
   sudo systemctl enable --now --no-block ermine-server-1
   sudo journalctl -fu ermine-server-1
   ```

## Give other services access to the socket

To let a service read the status and metrics from `/run/ermine/ermine.sock`, add the following to its unit:

```ini
[Service]
SupplementaryGroups=ermine
```

For example, a [DERP server](https://tailscale.com/docs/reference/derp-servers/custom-derp-servers#optional-verify-client-traffic-to-the-custom-derp-server) can then verify its clients:

```sh
derper -verify-clients -socket /run/ermine/ermine.sock
```

## Start services after Ermine

To bind a service to a tailnet address, add `After=ermine-server.service` to its unit. The service then waits until the control server answers and the interface has the address.
