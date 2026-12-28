# Design

Milestones M1 to M3 and the subnet routes of M4 are implemented. The rest is a proposal.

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

Clients do not let the server control routing. They accept private IPv4 ranges only, one address
inside the network for each peer, and networks behind peers only if the user turned that on.

The coordination server decides which public keys belong to the network. A compromised server
could therefore add a hostile device, although it could not decrypt traffic between existing
peers. Reducing this risk, for example by having existing devices sign new ones, is an open
question.

## Accounts

Each account on a server has its own network in its own folder: devices, join keys, rules and
routes. A request belongs to the account whose device token or join key it carries. From there on, a
separate handler with its own relay and checks deals with it, and it never opens another
account's data. A mistake in one feature therefore cannot mix accounts, and they may use the same
addresses, names and keys.

Accounts share the server process, its certificate and its STUN service, which keeps no data.
Whoever runs the server can manage all accounts.

## Access rules

Rules name the device that may open connections, the device it may reach, and the ports. They
are off until the owner turns restrictions on.

- The server keeps the rules and sends each device only the ones that let others in. Devices
  without a rule between them are not told about each other.
- The receiving device enforces them after WireGuard has checked the sender's address, so the
  relay and the network path do not matter.
- Answers to connections that a device opened are let through. When a rule is removed,
  connections that depended on it stop as well. Restarting a client forgets which connections it
  had opened, so under restrictions those must be opened again.
- Pings pass between devices that have any rule in that direction.
- Clients report that they enforce rules. While restrictions are on, one that does not gets no
  peers, instead of silently accepting everything.
- With or without restrictions, a device drops packets that are neither for itself nor for a
  network it forwards to.

The rules come from the coordination server, so they do not protect against a compromised one.

## Expiry

Access ends a set time after joining or renewal, and after a set time without a connection. The
server checks both on every request, before it records the visit, so an idle device cannot bring
itself back. An expired device gets no peers and is left out of everyone else's list, and the relay
closes its connection.

It remains a member. Its client keeps asking, so a renewal by the owner takes effect within
seconds. Renewal keeps the device's key pair; removing the device and joining again replaces it.

Clients keep existing connections while the server is unreachable, so an expiry that falls in that
time takes effect when the server is back.

## Device names

The client writes the names of the devices it can see to a marked block in `/etc/hosts`. This
needs no DNS server and does not compete with a VPN or proxy that manages DNS settings.

Each device has a full name under `knotwire.internal`; `.internal` is reserved for private
networks. It also has the short name, unless the hosts file already defines that name or it is
the name of the computer itself. Names from the server must be single DNS labels, so they cannot
add lines or other domains. A device can still choose a short name that is used on the local
network, which then leads to that device; `knotwire names off` avoids this.

If the block is damaged, the client leaves the file alone and logs it.

## Subnet routes

A gateway offers a network, the owner approves it on the server, and each device decides whether
to accept such routes. All three are needed.

The gateway does not route packets. It ends each TCP connection or UDP exchange in a userspace
network stack and opens a new one from itself. System forwarding, firewall and NAT settings stay
as they are, it works the same on macOS and Linux, and machines on the network see the gateway as
the sender. They cannot open connections to devices.

The owner can limit a network to some devices. The server announces it only to those, and the
gateway refuses packets from others, because a modified client could send them anyway. If the
client on the gateway is too old to do that, the server does not let it forward the network.
Removing a device from the network also removes it from these lists. An empty list means nobody.

Pings are not answered by the gateway itself. It sends its own ping and answers after the machine
did, so a ping shows whether the machine is there. This needs root on the gateway, which the
client has anyway.

`knotwire check` asks the server which condition for a connection fails. A device that may not use
a network is not told that it exists; the owner sees the full reason on the server. For a machine
behind a gateway, the server passes the target to the gateway with its next sync, and the gateway
tries to connect. The server asks only for targets that the device is allowed to reach, and the
gateway accepts only addresses on networks it forwards to.

A device does not accept a route that

- is not a private IPv4 network, or overlaps the Knotwire network;
- overlaps a network it is on itself, so a laptop in the office uses the office network;
- contains the address of the coordination server, whose connection would then depend on the
  tunnel it maintains.

It also stops using peer addresses inside an accepted network as direct paths, because the tunnel
would then run through itself.

## Releases

A tag such as `v0.1.0` on `main` starts the release workflow. It runs the tests, builds the archives
with `scripts/release.sh`, tests the Linux programs from the archive, and creates a draft release
with checksums and build provenance. The owner reviews and publishes the draft. Only the job that
creates the draft can write to the repository, and it runs no project code.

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
