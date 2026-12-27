# 005: Subnet routes

## Goal

One device gives the others access to the local network it is on, so machines there need no
client.

## In scope

- Gateway: `knotwire offer <network>...`, on macOS and Linux.
- Owner: `knotwire-server routes`, `approve <device> <network>`, `unapprove <device> <network>`.
- Other devices: `knotwire accept-routes on|off`.
- Access rules with a network as the target.
- TCP and UDP. The gateway opens the connections itself, so the local network needs no changes.

## Out of scope

Ping into the local network, IPv6 networks, public address ranges, exit nodes, several gateways
for one network, connections from the local network to devices.

## Acceptance

1. A device reaches a machine behind the gateway by its local address, over TCP and UDP. That
   machine has no Knotwire and no route back.
2. Nothing is routed unless the gateway offers, the owner approves and the device accepts.
3. Access rules apply per address and port. Removing a rule stops open connections.
4. A device that is on that network itself keeps using it directly.
5. A route never captures the connection to the server or to a peer.
6. Changes apply within seconds and without a restart.
