# Knotwire

A self-hosted private network for your own devices, built on WireGuard.

> **Status: early development.** Devices can connect across networks. There is no release and
> no security review yet, so do not rely on it to protect a network.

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

`up` runs until you stop it. To connect in the background and at every boot instead:

```bash
sudo bin/knotwire install    # run it again after an update
sudo bin/knotwire uninstall
```

Devices reach each other by name, for example `ssh nas` or `ssh nas.knotwire.internal`. The client
keeps the names in a marked block in `/etc/hosts`, and removes it when it stops. Names that the
file already defines are left alone. `knotwire names off` turns this off on one device.

`knotwire status` lists the devices. `knotwire-server remove <name>` cuts one off.

A device loses access 180 days after joining, or when it has not connected for 90 days. The owner
restores it on the server:

```bash
bin/knotwire-server devices          # shows when access ends
bin/knotwire-server renew laptop     # for another 180 days
bin/knotwire-server renew nas never  # for devices that must not drop out
```

`expire-after` and `expire-idle` change these limits. Networks created before this feature have no
limits until you set them. If a device is lost, remove it at once instead of waiting.

By default every device can reach every other one. To allow only what you list, on the server:

```bash
bin/knotwire-server allow laptop nas tcp/22,tcp/445
bin/knotwire-server allow '*' printer all
bin/knotwire-server restrict on       # nothing else gets through from now on
bin/knotwire-server rules             # shows the rules and their numbers
```

A rule works in one direction; answers get through. Changes take a few seconds.

One device can give the others access to the local network it is on. Machines there need no
changes:

```bash
bin/knotwire offer 192.168.5.0/24                          # on the device in that network
bin/knotwire-server approve office-mac 192.168.5.0/24      # on the server
bin/knotwire accept-routes on                              # on each device that needs it
```

If the device file belongs to root, use `sudo` for `offer` and `accept-routes`. This carries TCP
and UDP, but not ping. Without restrictions, every device may use an approved network. With
them, add rules such as `allow laptop 192.168.5.10/32 tcp/22`.

Devices connect directly when their routers allow it, and through the server otherwise. The log
of `knotwire up` shows which. The service logs to `/var/log/knotwire.log` on macOS and to
`journalctl -u knotwire` on Linux. Use `knotwire up --relay-only` to test the relay.

To connect devices on different networks, run the server on a machine with a public address and
open port 8440 for both TCP and UDP. Devices use UDP port 47810 and need no open ports.
If the server machine is also a device, join it with its public address, not `127.0.0.1`.

## Components

| Component | Role | State |
|---|---|---|
| `knotwire` | Client: joins a network and runs the tunnel | Works |
| `knotwire-server` | Coordination server and relay | Works |

See [docs/design.md](docs/design.md) for the design and milestones.

## Contributing

The design is still open. Issues with use cases or design feedback are welcome.

## License

[Apache License 2.0](LICENSE)

Knotwire is an independent project. It is not affiliated with Tailscale or with the
WireGuard project. WireGuard is a registered trademark of Jason A. Donenfeld.
