# Knotwire

A self-hosted private network for your own devices, built on WireGuard.

> **Status: design stage.** There is no working release yet. Do not rely on this
> project to protect a network.

## Goals

- Put laptops, servers and phones on one private network, wherever they are.
- Connect devices directly when possible, and through an encrypted relay when not.
- Run the whole system yourself: coordination server, relay and clients.
- Keep private keys on the device that created them.

## Planned components

| Component | Role |
|---|---|
| `knotwire` | Command-line client |
| `knotwired` | Background service that runs the tunnel on each device |
| `knotwire-server` | Coordination server: devices, public keys, addresses, access rules |
| `knotwire-relay` | Forwards encrypted packets when a direct connection fails |

See [docs/design.md](docs/design.md) for the design and milestones.

## Contributing

The design is still open. Issues with use cases or design feedback are welcome.

## License

[Apache License 2.0](LICENSE)

Knotwire is an independent project. It is not affiliated with Tailscale or with the
WireGuard project. WireGuard is a registered trademark of Jason A. Donenfeld.
