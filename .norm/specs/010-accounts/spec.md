# 010: Accounts with separate networks

## Goal

One server can serve several accounts. Each account has its own network, and nothing in one
account can reach or see anything in another. This is the base for the web admin page (011).

## In scope

- `knotwire-server add-account <name>` and `knotwire-server accounts`.
- `--account <name>` for every command that manages a network. Without it, commands manage the
  network made by `init`, so existing servers keep working unchanged.
- Separate device lists, join keys, rules, routes, expiry, relay and checks for each account.
- New accounts work without a server restart.
- README: complete download addresses.

## Out of scope

Signing up without the server's owner, sharing devices between accounts, removing accounts, the web
admin page itself.

## Acceptance

1. Two accounts can use the same addresses, device names and even the same public key without
   affecting each other.
2. A join key adds a device only to the account that created it.
3. A device cannot use the relay or checks to reach a device of another account.
4. Existing data folders and clients work without changes.
