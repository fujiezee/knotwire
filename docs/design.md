# Design

Milestones M1 and M2 are implemented. Everything after them is a proposal.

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
3. Each device asks the server for its public address with STUN, and reports it together with
   its local addresses.
4. Peers send probes to all of each other's addresses at the same time. This opens a path
   through most routers.
5. Until an address has answered, packets travel through the relay.

## Paths

WireGuard sees one fixed endpoint per peer. Below it, the transport picks the path for each
packet, so a change of path does not disturb connections inside the tunnel.

- A direct path is used only after a probe to that exact address has been answered.
- The path in use is checked every 5 seconds and dropped after 12 seconds of silence. Packets
  then use the relay while the search continues.
- Probes carry no user data. They are authenticated with HMAC-SHA256, using a key derived from
  the two devices' WireGuard keys. They do show the sender's public key.

The relay is part of `knotwire-server`. It runs over TLS on the same TCP port as the API, so it
also works on networks that block UDP. It forwards packets between devices of the network by
public key. It can see who talks to whom and how much, but not the contents.

Two devices that are both behind symmetric NATs always use the relay.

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
- Relay limits: how much traffic may one device send?
