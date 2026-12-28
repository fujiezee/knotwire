# 014: Security review

## Goal

Find and fix weaknesses that let someone reach a network, an account or a device without permission,
before more people are invited to the hosted server.

## In scope

- Server: joining, device tokens, account isolation, invitations, passwords, sessions, the public page,
  the web key, relay and limits.
- Client: what a hostile server, device or relay can make it do, including as root; the packet filter,
  subnet routes, hosts file, local admin page and service installation.
- Release workflow and dependencies with known vulnerabilities.
- Fixes for confirmed critical, high and medium findings, each with a test that fails without the fix.
- The test commands in `.norm/memory/verify.json`, which this project does not have yet.

## Out of scope

New features (two-factor sign-in, expiry warnings, an activity log), devices that sign new devices, tests
against the live server, an audit by an outside company.

## Assumptions

- Whoever runs the server is trusted as `docs/design.md` describes. Known limits stated there are not findings.
- A fix that changes behavior or compatibility with released clients is put to the owner first.

## Acceptance

1. Every area in scope was reviewed, and `findings.md` lists each finding with severity, evidence and outcome.
2. The code was reviewed twice, and each finding was checked against the code. (First planned with a second
   reviewer. Codex could not start, and the owner decided on 2026-12-29 that the same agent reviews again.)
3. No confirmed critical, high or medium finding is open without a decision by the owner.
4. All tests, the vulnerability check and `norm security --all` pass, or each exception has a reason.
