# Build and contribute

## Set up your environment

Open the repository in the dev container (`.devcontainer/`), or install the following:

- [rustup](https://rustup.rs), which installs the pinned Rust versions.
- A C and C++ compiler, and clang for `just sanitizers`.
- [just](https://just.systems), [cargo-nextest](https://nexte.st), `openssl`, and the OpenSSH client.
- For `just check`: [cargo-deny](https://github.com/EmbarkStudios/cargo-deny), [cargo-about](https://github.com/EmbarkStudios/cargo-about), [ShellCheck](https://www.shellcheck.net) 0.10 or later, and [zizmor](https://docs.zizmor.sh). Without `iproute2`, `nft`, and `iptables`, some network tests are skipped.
- For `just fuzz`: [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz).
- For the QEMU tests: `qemu-user`, `gcc-mipsel-linux-gnu`, `libc6-dev-mipsel-cross`, `gcc-aarch64-linux-gnu`, and `libc6-dev-arm64-cross`. Ubuntu 26.04 has no MIPS compilers: use Ubuntu 24.04 or the dev container.
- For `just e2e`: the tools in [Test](#test).
- For `just lab test`: the tools in [`lab.env.example`](../lab.env.example).
- For `just musl-toolchains`: an x86-64 host with `curl`, `git`, `make`, `patch`, and `zstd`.
- For `just actions-lock` and `just publish`: the [GitHub CLI](https://cli.github.com).
- For `just rebuild`: [cargo-auditable](https://github.com/rust-secure-code/cargo-auditable).

On Ubuntu 24.04 and later, let the tests create user namespaces:

```sh
sudo sysctl kernel.apparmor_restrict_unprivileged_userns=0
```

To list all commands, run `just`.

## Build

| Binary | Command |
| --- | --- |
| Current host, with Keenetic support | `cargo build --release --locked` |
| Current host, server only | `cargo build --release --locked --no-default-features` |
| Release build for `mipsel` or `aarch64` (Keenetic), or `x86_64` (Linux server) | `just build ARCH` |

To build a router package, run the following, where `ARCH` is `mipsel` or `aarch64`. The first command installs the C toolchain into `/opt/x-tools`, or into `ERMINE_MUSL_TOOLCHAINS` if it's set. The last command prints the path of the package.

```sh
just musl-toolchains ARCH
just build ARCH
just package ARCH
```

## Test

| Command | Description |
| --- | --- |
| `just check` | Runs the main CI checks. |
| `just test` | Runs each test in its own process. Some tests fail with `cargo test`, which shares one. |
| `just e2e` | Runs tests in network namespaces with a temporary Headscale. Needs `/dev/net/tun`, `iproute2`, `nft`, `ping`, `openssl`, `curl`, and `socat`. Some cases also need `iptables`, `wg`, `dig`, `iperf3`, `miniupnpd`, and `upnpc`. |
| `just miri`, `just sanitizers`, `just fuzz` | Check memory safety. |
| `just test-mipsel` and `just test-aarch64` | Run the processor-dependent tests in QEMU. |
| `just test-arch` | Runs the same tests without QEMU. |

### Test on your own hardware

Copy `lab.env.example` to `lab.env`, and list only routers and servers that tests may change. To check them, run `just lab`. For a shell on one, run `just lab ssh NAME`.

To test routing, exit nodes, DNS, speed, and the package on a machine that has no Ermine or Tailscale, run `just lab test NAME`. It takes about 8 minutes on a router, and restores the machine even if the connection breaks. To run only some cases, add their names; an unknown name lists them.

## Code layout

| Crate | Contents |
| --- | --- |
| `ermine` | Binary |
| `ermine-app` | Command line and startup |
| `ermine-engine` | Packet loops, peer routing, and status |
| `ermine-io` | TUN, UDP batches, crypto threads, and queues |
| `ermine-wg` | WireGuard handshakes and sessions |
| `ermine-crypto` | Ciphers, with assembly for `mipsel` and `aarch64` |
| `ermine-mlkem` | ML-KEM-768, compiled for size |
| `ermine-control` | Control protocol and network map |
| `ermine-disco` | Path discovery, STUN, port mapping, and peer relays |
| `ermine-derp` | DERP relays |
| `ermine-net` | Routes, policy rules, and firewall |
| `ermine-dns` | MagicDNS |
| `ermine-tka` | Tailnet Lock |
| `ermine-keenetic` | Keenetic support |
| `ermine-localapi` | Status socket and metrics |
| `ermine-core` | Shared types, settings, and logs |
| `xtask` | Build, test, and release tasks |

`fuzz/` is a separate workspace.

## Release

For the maintainer: [Release Ermine](release.md).
