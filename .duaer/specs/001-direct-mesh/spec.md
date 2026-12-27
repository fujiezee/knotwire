# 001: Direct mesh on one LAN (M1)

## Goal

Two macOS or Linux devices join one self-hosted server and reach each other over WireGuard.

## In scope

- `knotwire-server`: one-time join keys, device list, removal, address assignment.
- `knotwire`: `join`, `up` (foreground, needs root) and `status`.
- Pinned TLS between client and server. Private keys never leave the device.

## Out of scope

NAT traversal, relay, access rules, DNS names, background service, other platforms.

## Acceptance

1. A join key works once and expires.
2. Each device keeps one fixed address inside the network.
3. Two devices exchange traffic through the tunnel (automated, userspace network stack).
4. A removed device loses access on the other devices.
5. On two real Macs on one LAN, `ping` and `ssh` work through the Knotwire addresses, and the
   existing Tailscale connection keeps working.

## Assumptions

- For individuals and small teams who host the server themselves.
- Default network `10.77.0.0/16`, chosen to avoid `100.64.0.0/10`.
