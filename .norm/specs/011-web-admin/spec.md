# 011: Web admin page

## Goal

An account's owner manages the network in a browser instead of on the server's command line.

## In scope

- `knotwire admin` on a device of the network serves the page on that device only and passes
  requests to the server with the device's identity.
- `knotwire-server admin-password [--account <name>]` creates a new random password and shows it once.
- Devices: name, address, online, end of access; renew and remove.
- Add a device: one-time key with commands to copy.
- Subnet routes: approve, withdraw, choose devices.
- Access rules: add, remove, turn restrictions on and off.
- Connection check for any device.
- English and Chinese, chosen from the browser's language.
- `knotwire-server serve --web <domain>`: the same page on the internet over HTTPS, signed in to with
  account and password, with a limit on wrong passwords. Added at the owner's request.
- `knotwire-server web` and `web-key`: the public page on a machine other than the server.

## Out of scope

Several administrators, sign-in with other services, opening an account on the page, managing several
accounts at once.

## Acceptance

1. On a device, no admin request works without its token and the account's password. On the public
   page, none works without account and password.
2. An administrator sees and changes only their own account.
3. Other websites open in the same browser cannot use the page.
4. A new password ends existing sessions. The page never receives password or token hashes.
5. Everything in scope works in a real browser.
