# 007: Key expiry

## Goal

A device that is lost or no longer used loses its access without anyone having to remember it.

## In scope

- `knotwire-server expire-after <days>|never`: how long access lasts after joining or renewal.
- `knotwire-server expire-idle <days>|never`: access ends when a device has not connected for
  this long.
- `knotwire-server renew <device> [<days>|never]`: extend or restore access. `never` also exempts
  the device from the idle limit.
- `devices` and `knotwire status` show when access ends.
- New networks start with 180 and 90 days. Existing networks change only when the owner says so.

## Out of scope

Changing a device's key pair on renewal (joining again does that), renewal by the device itself,
notifications.

## Acceptance

1. An expired device loses its peers, its peers lose it, and it can no longer use the relay.
2. An idle device that expired does not regain access by connecting again.
3. After `renew` it reconnects within seconds, with the same name and address, without a restart.
4. Setting the policy does not cut off devices that joined before it, except by the idle limit.
5. Clients from before this change are cut off as well.
