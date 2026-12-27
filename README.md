# Knotwire

A self-hosted private network for your own devices, built on WireGuard.

> **Status: early development.** Devices on one local network can connect. There is no
> release and no security review yet, so do not rely on it to protect a network.

## Goals

- Put laptops, servers and phones on one private network, wherever they are.
- Connect devices directly when possible, and through an encrypted relay when not.
- Run the whole system yourself: coordination server, relay and clients.
- Keep private keys on the device that created them.

## Try it

You need Go 1.25 or later, and macOS or Linux.

```bash
go build -o bin/ ./cmd/...
```

On the machine that coordinates the network:

```bash
bin/knotwire-server init
bin/knotwire-server serve
bin/knotwire-server key      # in another terminal; prints a one-time join key
```

On each device, with its own join key:

```bash
bin/knotwire join --server 192.168.1.4:8440 <join key>
sudo bin/knotwire up
```

`knotwire status` lists the devices. `knotwire-server remove <name>` cuts one off.

The server needs TCP port 8440. Devices use UDP port 47810.

## Components

| Component | Role | State |
|---|---|---|
| `knotwire` | Client: joins a network and runs the tunnel | Works on one local network |
| `knotwire-server` | Coordination server: devices, public keys, addresses | Works |
| Relay | Forwards encrypted packets when a direct connection fails | Planned |

See [docs/design.md](docs/design.md) for the design and milestones.

## Contributing

The design is still open. Issues with use cases or design feedback are welcome.

## License

[Apache License 2.0](LICENSE)

Knotwire is an independent project. It is not affiliated with Tailscale or with the
WireGuard project. WireGuard is a registered trademark of Jason A. Donenfeld.
