# 006: Device names

## Goal

People reach a device by its name, for example `ssh mini`, instead of its address.

## In scope

- The client keeps a marked block in `/etc/hosts` with the devices it can see: the short name
  and `<name>.knotwire.internal`.
- On by default; `knotwire names on|off` changes it on one device.

## Out of scope

A DNS server, renaming devices, names for machines behind a subnet route.

## Acceptance

1. A device's name resolves within seconds of joining, and stops when it is removed.
2. Everything outside the block stays exactly as it was.
3. Names the file already defines, `localhost` and this device's own name are never taken over.
4. A name from the server cannot add other content to the file.
5. The block disappears when the client stops, is uninstalled, or names are turned off.
