# 002: NAT traversal and relay (M2)

## Goal

Two devices on different networks reach each other: directly when their routers allow it, and
through the self-hosted server when they do not.

## In scope

- Public address discovery with STUN, answered by the coordination server.
- Authenticated probes that open and check direct paths, over IPv4 and IPv6.
- A relay inside `knotwire-server`, over TLS on the same port, so it also works where UDP is
  blocked.
- Automatic switching between relay and direct paths.

## Out of scope

Separate or multiple relays, relay rate limits, port mapping (UPnP), access rules, DNS names.

## Acceptance

1. Two devices behind separate address- and port-restricted NATs connect directly.
2. Two devices behind symmetric NATs exchange traffic through the relay.
3. A connection moves from the relay to a direct path, and back when that path fails, without
   breaking open TCP connections.
4. The relay never holds a key that could decrypt traffic, and drops removed devices.
5. Two real devices on different networks connect through a server with a public address.
