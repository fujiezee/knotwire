# Knotwire

A self-hosted private network for your own devices, built on WireGuard.

> **Status: early development.** Devices can connect across networks. There is no
> security review yet, so do not rely on it to protect a network.

## Goals

- Put laptops, servers and phones on one private network, wherever they are.
- Connect devices directly when possible, and through an encrypted relay when not.
- Run the whole system yourself: coordination server, relay and clients.
- Keep private keys on the device that created them.

## Set up

**1. The server.** Use a Linux machine with a public address, and open port 8440 for TCP and UDP. A
Mac works too. Run:

```bash
curl -fsSL https://github.com/fujiezee/knotwire/releases/latest/download/install.sh | sh -s -- server
```

This installs the server, starts it now and at every boot, and prints the line for the first device. If
the machine does not know its public address, as on many cloud servers, add
`--address <public address>`.

**2. Each device,** with macOS or Linux. Run the line that the server printed:

```bash
curl -fsSL https://github.com/fujiezee/knotwire/releases/latest/download/install.sh | sh -s -- '<join key>'
```

The device connects now and at every boot. A key works once, within an hour. For the next device, use
**Add device** on the admin page, or `sudo knotwire-server key` on the server.

**Update.** Run the script without a key. It keeps the network and all settings:

```bash
curl -fsSL https://github.com/fujiezee/knotwire/releases/latest/download/install.sh | sh
```

The script checks each download against its checksum. To check that an archive was built from this
repository, run `gh attestation verify <archive> -R fujiezee/knotwire`. To build from source, use Go 1.26.12
or later: `go build -o bin/ ./cmd/...`

`sudo knotwire uninstall` and `sudo knotwire-server uninstall` stop the programs and keep the data.

## Use

Devices reach each other by name, for example `ssh nas` or `ssh nas.knotwire.internal`. The client
keeps the names in a marked block in `/etc/hosts`, and removes it when it stops. Names that the
file already defines are left alone. `knotwire names off` turns this off on one device.

On a Linux server that was set up as above, `knotwire-server` commands need `sudo`.

`knotwire status` lists the devices. `knotwire-server remove <name>` cuts one off.

A device loses access 180 days after joining, or when it has not connected for 90 days. The owner
restores it on the server:

```bash
knotwire-server devices          # shows when access ends
knotwire-server renew laptop     # for another 180 days
knotwire-server renew nas never  # for devices that must not drop out
```

`expire-after` and `expire-idle` change these limits. Networks created before this feature have no
limits until you set them. If a device is lost, remove it at once instead of waiting.

One server can serve several accounts, for example for different families or teams. Each account
has its own network. Accounts cannot see or reach each other's devices:

```bash
knotwire-server add-account studio
knotwire-server key --account studio        # devices that join with this key belong to studio
knotwire-server devices --account studio
```

Commands without `--account` manage the network that `init` created.

You can manage a network in the browser instead of with commands. Create a password on the server,
then open the page on any device of the network:

```bash
knotwire-server admin-password    # shows a new password once; add --account studio for others
knotwire admin                    # on a device; opens at http://127.0.0.1:8441
```

The server can also offer the page on the internet, for signing in with an account and its password:

```bash
sudo knotwire-server install --web knotwire.example.com
```

The domain must lead to the server, and ports 80 and 443 must be open. The certificate comes from
Let's Encrypt, whose terms you accept with this option. The first account is called `default`.
With `--site <folder>` the domain shows a homepage of your own, and the admin page moves to `/admin/`.

On this page the account `default` also manages the others. Under Accounts it creates invitation
links. Each link lets one person choose an account name and password. An account can have limits for
its devices and for the traffic that the relay carries in a month. When that is used up, only direct
connections work until the next month. The same is possible with commands:

```bash
knotwire-server limit --account studio --devices 10 --relay-gb 5    # 0 means no limit
knotwire-server suspend --account studio                            # until: resume --account studio
knotwire-server accounts                                            # devices and relayed traffic
```

Whoever has the password of `default` controls all accounts, so do not share it.

The page can also run on another machine, which needs nothing but a key:

```bash
knotwire-server web-key > web-key      # on the server; move the file to the other machine
knotwire-server web --domain knotwire.example.com --server 203.0.113.1:8440 --key-file web-key
```

By default every device can reach every other one. To allow only what you list, on the server:

```bash
knotwire-server allow laptop nas tcp/22,tcp/445
knotwire-server allow '*' printer all
knotwire-server restrict on       # nothing else gets through from now on
knotwire-server rules             # shows the rules and their numbers
```

A rule works in one direction; answers get through. Changes take a few seconds.

One device can give the others access to the local network it is on. Machines there need no
changes:

```bash
knotwire offer 192.168.5.0/24                          # on the device in that network
knotwire-server approve office-mac 192.168.5.0/24      # on the server
knotwire accept-routes on                              # on each device that needs it
```

If the device file belongs to root, use `sudo` for `offer` and `accept-routes`. This carries TCP,
UDP and ping. Every device may use an approved network, unless you name the ones that may:

```bash
knotwire-server approve office-mac 192.168.5.0/24 --for laptop,phone
```

Rules such as `allow laptop 192.168.5.10/32 tcp/22` narrow this down further when restrictions
are on.

When a connection does not work, `check` goes through everything it needs and names what is
missing:

```bash
knotwire check 192.168.5.10:22                    # on the device that wants to connect
knotwire check nas:22
knotwire-server check laptop 192.168.5.10:22      # on the server, with more detail
```

Devices connect directly when their routers allow it, and through the server otherwise. The log
of `knotwire up` shows which. The service logs to `/var/log/knotwire.log` on macOS and to
`journalctl -u knotwire` on Linux. Use `knotwire up --relay-only` to test the relay.

Devices use UDP port 47810 and need no open ports. To run the server without installing it, use
`knotwire-server init` and `knotwire-server serve`; devices then join with
`knotwire join --server <address> <join key>`.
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
