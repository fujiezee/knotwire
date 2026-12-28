# 015: Simple setup

## Goal

One line of shell sets up a server, and one line connects a device. Confirmed by the owner on 2026-12-29.

## In scope

- `install.sh`, published with each release: downloads the programs for this system, checks them against
  `SHA256SUMS`, installs them. With a join key it also joins and starts the client. With `server` it sets
  up the server. Without arguments it updates what is installed and keeps identity and settings.
- Join keys that contain the server's address: `<key>@<address>`. The old form with `--server` still works.
- `knotwire-server install`: creates the network, runs the server in the background and at every boot, and
  prints the line for the first device. `knotwire-server uninstall` stops it and keeps the data.
- "Add device" on the admin page shows one line. README and homepage in both languages match.

## Out of scope

Automatic updates, Homebrew, deb and rpm packages, Windows, phones, moving existing servers.

## Assumptions

- On Linux the server runs as its own system user, with its data in `/var/lib/knotwire-server`. On macOS it
  runs as the person who installs it, with the data in the home folder as before.
- The server cannot know a public address behind cloud NAT. It takes the address of its network interface
  and says how to set another one. It asks no outside service.
- The script comes from the same place as the checksums. They catch damaged downloads, not a
  compromised release; `gh attestation verify` remains for that.

## Acceptance

1. On a clean Linux system, one line sets up a server and prints a line that connects a device as is.
2. On a clean macOS system, one line connects a device.
3. Server and client start again after a crash and at boot.
4. A changed download is refused, and nothing is installed.
5. Running the script again updates the programs and keeps network, devices and settings.
6. Old join keys, commands and existing installations work as before.
7. The server does not run as root on Linux, and its commands leave no files it cannot read.
