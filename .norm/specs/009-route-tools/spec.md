# 009: Subnet routes for chosen devices, checks and ping

## Goal

The owner can open a network behind a device to some devices only, and can find out why a
connection does not work.

## In scope

- `knotwire-server approve <device> <network> --for <device>[,<device>...]`. Without `--for`, every
  device may use the network, as before. Approving again replaces the list.
- `knotwire check <address or device>:<port>`: goes through each condition for a TCP connection and
  names the first one that fails. For networks behind a device, that device tries the target too
  and reports the interface it used.
- `knotwire-server check <device> <address>:<port>`: the server's part, with full detail.
- Ping to machines behind a device.

## Out of scope

Several gateways for one network, exit nodes, ping larger than the MTU, checks of UDP ports.

## Acceptance

1. A device that is not on the list cannot reach the network and does not learn that it exists,
   also when it runs an older or modified client.
2. A gateway whose client cannot enforce the list does not get to forward that network.
3. Removing a listed device never opens the network to everyone, and a new device with the same
   name does not inherit access.
4. `check` names the condition that fails: network, access rule, this device's settings, tunnel,
   gateway, or target.
5. Ping gets an answer only when the machine answered. With restrictions on, it needs a rule.
6. Clients from before this change keep working.
