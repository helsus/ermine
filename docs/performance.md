# Tune and profile Ermine

Ermine chooses its settings for the hardware. To see them, run `ermine status -v`. Change one only if a measurement shows an improvement.

## Change performance options

For ranges and fixed defaults, see [Commands and options](commands.md#performance).

| Option | Description |
| --- | --- |
| `--workers N` | Crypto threads for each direction. On an MT7621 router, both directions share them. With `0`, the packet threads encrypt and decrypt. |
| `--lanes N` | Experimental: parallel packet paths, for a server with many busy peers. Ermine receives the traffic of one peer on one path. In one test, two paths carried 18% more traffic and used 46% more CPU time per GB. Routers and hosts with up to 4 CPUs ignore this option. |
| `--socket-buffer BYTES` | Size of each UDP buffer. The default is 4 MiB, or 1 MiB on a 32-bit host or with less than 512 MB of RAM. |
| `--offload off` | Turns off GSO, GRO, and checksum offload, to work around driver problems. |
| `--tun-queue N` | Number of packets that can wait for Ermine in each TUN device. A higher value avoids drops in bursts, and a lower value keeps the ping short during an upload. If the [`tun-queue` drop counter](metrics.md) grows, try a higher value. |
| `--mtu N` | MTU inside the tunnel. Above 1280, every path must support the larger packets. |

## Turn on UDP GRO forwarding

On a Linux exit node or subnet router, UDP GRO forwarding on the WAN interface makes QUIC faster. If it's off, Ermine logs the command that turns it on. To find the command, run `sudo journalctl -u ermine-server | grep GRO`, not `ermine log`. To keep the setting after a reboot, see [Linux optimizations](https://tailscale.com/docs/reference/best-practices/performance#linux-optimizations-for-subnet-routers-and-exit-nodes) in the Tailscale documentation.

## Benchmark results

The Keenetic Giga (KN-1010) has an MT7621, a dual-core MIPS CPU with four threads. It forwarded traffic between two other hosts that ran `iperf3`, through a direct tunnel with an MTU of 1280. Each value is the median of at least three 12-second runs. The ping of WireGuard in the kernel is the median of two. CPU time covers the whole router, not only the daemon.

| Measurement | Ermine | tailscaled 1.106.6 | boringtun 0.7.1 | WireGuard in the kernel |
| --- | ---: | ---: | ---: | ---: |
| Upload, 1 stream | 133 Mbit/s | 26 Mbit/s | 38 Mbit/s | 152 Mbit/s |
| Download, 1 stream | 191 Mbit/s | 27 Mbit/s | 36 Mbit/s | 213 Mbit/s |
| Upload, 4 streams | 131 Mbit/s | 22 Mbit/s | 35 Mbit/s | 150 Mbit/s |
| Download, 4 streams | 174 Mbit/s | 24 Mbit/s | 35 Mbit/s | 206 Mbit/s |
| CPU time per MB sent | 210 ms | 1,175 ms | 355 ms | 172 ms |
| CPU time per MB received | 142 ms | 1,120 ms | 375 ms | 134 ms |
| Ping, idle | 1.4 ms | 2.7 ms | 1.0 ms | 0.9 ms |
| Ping during an upload | 15 ms | 21 ms | 6 ms | 8 ms |
| Ping during a download | 14 ms | 22 ms | 6 ms | 14 ms |
| Memory, idle | 6 MB | 42 MB | 2 MB | - |
| Memory after the test | 8 MB | 50 MB | 2 MB | - |
| CPU use of the router, idle | 3.3% | 4.2% | 3.1% | 2.8% |

Without a tunnel, the router forwarded 879 Mbit/s, the ping was 0.5 ms, and the idle CPU use was 2.9%.

- boringtun needed a one-line fix to open a TUN device on MIPS.
- The speed of WireGuard in the kernel depends on the CPU thread that KeeneticOS gives to the peer. The table shows the fastest of the four. The others reached 120-143 Mbit/s up and 204-209 Mbit/s down.

## Run a benchmark

To compare both daemons in network namespaces on one host, install `iperf3` and the tools of [`just e2e`](build.md#test), commit your changes or set `BENCH_ALLOW_DIRTY=1`, and then run the following:

```sh
BENCH_WORKERS=auto just bench-e2e ermine tailscaled
```

To measure a router, run `iperf3` between two other hosts. Alternate the builds and repeat each run: single runs can differ by 5% or more.

## Profile

Ermine's own sampling profiler also works on routers without `perf_events`.

> [!CAUTION]
> Samples include CPU registers, which can contain keys. Don't publish a profile from a device with a real identity.

1. Build Ermine with the profiler:

   ```sh
   ERMINE_PROFILE=profiling just build mipsel --features profiling
   ```

1. Set `ERMINE_PROFILE_OUT` to an output file, and start the daemon. To write the samples, stop it or send it `SIGUSR2`.

1. Read the samples. Replace `BINARY` with your build and `DUMP` with the output file:

   ```sh
   just profile symbolize BINARY DUMP
   ```
