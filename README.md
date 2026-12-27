# Ermine

Ermine connects Keenetic routers and Linux servers to a [Tailscale](https://tailscale.com) or [Headscale](https://headscale.net) network, called a *tailnet*. It's a single Rust binary with userspace WireGuard, built for devices with little memory and flash.

> [!NOTE]
> Ermine started as a way to run Tailscale a little faster on an old MIPS router. It hasn't had an independent security audit, and it isn't affiliated with Tailscale Inc. or Keenetic.

Speed on a Keenetic Giga, a router with a dual-core MIPS CPU, with one TCP stream:

| | Upload | Download | CPU time per MB, up / down | Ping | Memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Ermine** | 133 Mbit/s | 191 Mbit/s | 210 / 142 ms | 1.4 ms | 8 MB |
| tailscaled 1.106.6 | 26 Mbit/s | 27 Mbit/s | 1,175 / 1,120 ms | 2.7 ms | 50 MB |
| boringtun 0.7.1 | 38 Mbit/s | 36 Mbit/s | 355 / 375 ms | 1.0 ms | 2 MB |
| WireGuard in the KeeneticOS kernel | 152 Mbit/s | 213 Mbit/s | 172 / 134 ms | 0.9 ms | - |

boringtun and the kernel provide only WireGuard, without a tailnet. For the method and more results, see [Benchmark results](docs/performance.md#benchmark-results).

| Feature | Keenetic | Linux |
| --- | :---: | :---: |
| Tailscale and Headscale | :white_check_mark: | :white_check_mark: |
| Subnet router | :white_check_mark: | :white_check_mark: |
| Offer an exit node | :white_check_mark: | :white_check_mark: |
| Use an exit node | :white_check_mark: | :white_check_mark: |
| Choose an exit node for each LAN device | :white_check_mark: | :x: |
| Peer relay | :white_check_mark: | :white_check_mark: |
| Post-quantum handshakes | :white_check_mark: | :white_check_mark: |
| MagicDNS and split DNS | :white_check_mark: | :white_check_mark: |
| DNS over HTTPS and DNS over TLS | :white_check_mark: | :white_check_mark: |
| Tailnet Lock | :white_check_mark: | :white_check_mark: |
| Ephemeral nodes | :x: | :white_check_mark: |
| Tailscale SSH, Taildrop, Serve, and Funnel | :x: | :x: |

Ermine runs on Keenetic routers with KeeneticOS 5 and Entware (`mipsel` and `aarch64`), and on Linux servers (`x86_64`, or `aarch64` if you build it yourself). For all features and limits, see [Compatibility with Tailscale](docs/control.md).

## Get started

- On a Keenetic router, [install the package](docs/keenetic.md#install-ermine).
- On a Linux server, [install the systemd service](docs/servers.md#install-ermine).

To try Ermine on Linux without installing it, you need [rustup](https://rustup.rs) and a C compiler. In a clone of this repository, run the following, and then open the URL that Ermine prints:

```sh
cargo build --release --locked --no-default-features
sudo ./target/release/ermine up
```

## Documentation

Guides:

- [Use Ermine on Keenetic](docs/keenetic.md)
- [Run Ermine on a Linux server](docs/servers.md)
- [Set up routes, exit nodes, and DNS](docs/networking.md)
- [Choose the WAN](docs/underlay.md)
- [Monitor Ermine with Prometheus](docs/metrics.md)
- [Tune and profile Ermine](docs/performance.md)
- [Build and contribute](docs/build.md)

Reference:

- [Commands and options](docs/commands.md)
- [Compatibility with Tailscale](docs/control.md)
- [How packets travel](docs/transport.md)
- [Keenetic internals](docs/keenetic-internals.md)

## Security

To report a vulnerability, see the [security policy](SECURITY.md).

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. See also the [third-party notices](THIRD_PARTY_NOTICES.md).
