# Findings

Reviewed at `ed92074` (v0.4.0 plus a change to a test). Severity assumes the trust model in `docs/design.md`.

| # | Severity | Finding | Outcome |
|---|---|---|---|
| 1 | High | Releases are built with Go 1.25.0 and old libraries that have known vulnerabilities | Fixed, needs a release |
| 2 | Medium | A device can guess the admin password without limit | Fixed, needs a release |
| 3 | Low | The local admin page passes on requests other than admin actions, without a session | Fixed |
| 4 | Low | Saving settings with `sudo` changes the owner of a path that the user controls | Fixed |
| 5 | Low | Workflow actions are named by tags, which can be moved | Fixed |
| 6 | Low | `knotwire check` prints text from another device without cleaning it | Fixed |
| 7 | Low | Names and errors from the coordination server reach the client's log without cleaning | Open |
| 8 | Low | A device can make the server write to disk on every sync by changing its addresses | Open |
| 9 | Low | Someone who knows the password of an account can sign in again and again, which slows down others | Open |

## 1. Go and libraries

`go.mod` said `go 1.25.0`, and the workflow installs exactly that version. `go version -m` shows it in the
published v0.4.0. `govulncheck` reports more than 30 vulnerabilities in code that Knotwire calls, among them
in `net/http`, `crypto/tls` and `crypto/x509`; several are fixed only in Go 1.26. They were not assessed
one by one. Now Go 1.26.12 and current `golang.org/x` libraries, with no known vulnerability on macOS or Linux.

## 2. Guessing the admin password

The limit of 10 wrong passwords existed only on the public page. A device's token was enough to call
`/v1/admin/sign-in` on the server, which had no limit. Any member of an account could therefore try passwords
without end, and take up the two places for hashing that all accounts share. For the account `default`, the
password controls all accounts. The server now counts for each device, and for each session when the
password is changed. Test: `TestDeviceCannotGuessPassword`.

## 3. Local admin page

`/api/..%2Fsync` became `/v1/sync` on the server, with the device's token. Any user of the computer could read
the list of devices while `knotwire admin` ran. Test: `TestPagePassesOnlyActions`.

## 4. Settings saved with sudo

The file was renamed first and then given to the user by its path. A program running as that user could put a
hard link to another file there in between, and so become its owner. The file now changes hands before
it gets its name. Found by reading; there is no test, because it needs root.

## 7, 8 and 9

These need the server or a member of the network to be hostile, and give no access. An account that does
8 or 9 can be suspended. Left for a later job.

## Checked, nothing found

Join keys and their single use; device tokens; certificate pinning; expiry, suspension and removal; separation of
accounts, their names and folders; invitations; password storage; sessions, cookies, cross-site requests and
DNS rebinding; scripts in the page; the web key; relay addressing and traffic count; STUN; packet parsing,
fragments and connection tracking; subnet routes and forwarding; the hosts file; probes; service files.

## Not checked

The live server's configuration, wireguard-go and gVisor themselves, `test/service.sh` (it changes the
installed service). Both reviews were done by the same agent, so a second opinion is still worth having.
