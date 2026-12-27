# 004: Access rules

## Goal

The owner decides which device may reach which device, and on which ports.

## In scope

- `knotwire-server allow <from> <to> <ports>`, `rules`, `disallow <number>`, `restrict on|off`.
- Ports: `all`, or a list such as `tcp/22,tcp/8000-8010,udp/53`. `*` stands for every device.
- Without `restrict on`, all devices reach each other, as before.
- The receiving device enforces the rules. Replies to connections it opened are let through.

## Out of scope

Groups and tags, rules for subnet routes (next job), a web interface.

## Acceptance

1. With restrictions on, only traffic matching a rule is delivered, including through the relay.
2. A rule works in one direction. Replies pass; new connections the other way do not.
3. Removing a rule also stops connections that are already open, within seconds.
4. Devices without a rule between them do not see each other.
5. Clients too old to enforce rules are cut off while restrictions are on.
6. Removing a device removes its rules.
7. A device never accepts packets addressed to anyone else, with or without restrictions.
