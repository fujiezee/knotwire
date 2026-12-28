# 013: Hosted accounts by invitation

## Goal

People use Knotwire on the owner's server without running one: they open an invitation, choose an
account name and password, and connect their devices. First of three steps; public sign-up and more
clients come later.

## In scope

- Invitations: created and revoked by the owner on the public page, valid once and for 30 days.
- Registration with an invitation: account name, password chosen by the user.
- Limits for each account: devices (default 10) and relayed traffic per month (default 5 GB). When the
  traffic is used up, the relay stops for that account; direct connections continue.
- Owner's page, for the account `default` on the public page only: accounts with devices, traffic and
  state; change limits, suspend, resume, reset a password.
- Users change their own password and see their usage.
- Commands: `limit`, `suspend`, `resume`; `accounts` shows usage.
- Load test of one server. Daily backup on the hosted server.

## Out of scope

Email, public sign-up, payment, several relays, a database, deleting accounts on the page.

## Assumptions (confirmed by the owner)

10 devices, 5 GB a month, 20 invitations to start, relay on the existing server, no email address
collected; the owner resets forgotten passwords.

## Acceptance

1. An invitation creates exactly one account, also when used twice at the same time.
2. The limits hold for devices and traffic, survive a restart, and do not affect other accounts.
3. A suspended account cannot sync, relay, join or sign in; after resuming, its devices reconnect.
4. Only the owner on the public page can use the owner's actions.
5. Passwords chosen by users are stored with a slow, salted hash. Guessing is limited, also in parallel.
6. Existing networks have no limits and work as before, with old clients too.
7. The page works in a real browser in both languages, on desktop and mobile.
