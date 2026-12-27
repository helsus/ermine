# How packets travel

Ermine runs WireGuard in userspace. One thread handles outgoing packets, and one handles incoming packets. On most hardware, [more threads](performance.md#change-performance-options) help with encryption.

## Paths

For each peer, Ermine uses the first of these paths that works:

1. Direct UDP.
1. A peer relay.
1. A [DERP relay](https://tailscale.com/docs/reference/derp-servers).

Between paths of the same kind, Ermine prefers the lowest round-trip time. If the times are close, it prefers private and IPv6 addresses. Ermine leaves a direct path if the peer answers no probe for 15 seconds, or if Ermine sends packets and hears nothing for about 3 seconds. A peer relay replaces a working direct path only if the direct path takes 60 ms or more, and the relay is at least 30% and 30 ms faster.

## Post-quantum handshakes

WireGuard handshakes combine X25519 with ML-KEM-768, [as in Tailscale 1.106](https://tailscale.com/docs/concepts/post-quantum-cryptography). This protects recorded traffic from future quantum computers. Identities are only classical, so an attacker who has a quantum computer at the time of the handshake can impersonate a peer.

If a peer doesn't support post-quantum handshakes, Ermine uses a classical one. To refuse classical handshakes, use `--pqc-require`, or `--pqc-require=PEERS` for some peers only. To see the handshake type of each tunnel, run `ermine status -v`.

TLS connections to the control server, relays, and resolvers use the same combination if the server supports it.

## Processes

Ermine runs as two processes:

| Process | Responsibilities |
| --- | --- |
| Service | Packets, control, path discovery, relays, access rules, and DNS |
| Network helper | Interfaces, routes, policy rules, firewall, sysctls, and the router's network manager |

The helper records its changes to the system in a ledger, so that it or the next start can undo them after a crash.

The ledger and other runtime files are in `RUNTIME_DIRECTORY` if it's set, in `/run/ermine` if `/run` is in RAM, and otherwise in `/tmp/ermine-UID`. This directory must be in RAM, or Ermine doesn't start.
