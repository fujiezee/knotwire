# Design

Milestone M1 is implemented. Everything after it is a proposal.

## Principles

1. **Use established cryptography.** Tunnels use WireGuard through
   [wireguard-go](https://git.zx2c4.com/wireguard-go/about/). Knotwire does not define its own
   encryption.
2. **Private keys stay on the device.** The coordination server only sees public keys.
3. **The relay cannot read traffic.** It forwards packets that are already encrypted.
4. **Self-hosting is the default.** No hosted account is required.

## How a connection is made

1. A device creates a key pair and joins with a one-time key from the coordination server.
2. The server assigns a private address and sends the device its list of allowed peers.
3. Devices report their local addresses, and peers on the same network connect directly.

Planned for M2:

1. Peers find their public endpoints with STUN and exchange them through the server.
2. Both sides try to connect directly by UDP hole punching.
3. If that fails, traffic goes through the relay while direct attempts continue.

## Trust model

A join key contains a one-time secret and the fingerprint of the server's TLS certificate. The
client checks the fingerprint before it sends the secret, so nobody on the local network can
pose as the server. The server stores only hashes of join keys and device tokens.

Clients do not let the server control routing. They accept private IPv4 ranges only, and one
address inside the network for each peer.

The coordination server decides which public keys belong to the network. A compromised server
could therefore add a hostile device, although it could not decrypt traffic between existing
peers. Reducing this risk, for example by having existing devices sign new ones, is an open
question.

## Milestones

| Milestone | Result |
|---|---|
| M1 | Two macOS or Linux devices join one server and reach each other directly |
| M2 | NAT traversal, with relay fallback |
| M3 | Access rules, device names (DNS), key expiry |
| M4 | Subnet routes and exit nodes |
| M5 | Windows, iOS and Android clients |

## Open questions

- Sign-in: one-time keys only, or OpenID Connect as well?
- Relay transport: UDP only, or HTTPS too for networks that block UDP?
