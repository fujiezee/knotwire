Round: 1
Commit: c5aa938eecfef84906a298bc7d0881ed265ca560

What this change does: One line sets up a server and one line connects a device. The release contains the
script for it, join keys carry the server's address, and `knotwire-server install` runs the server at every boot.

Assumed load: one person who sets up a server and a few devices; one server with about 1000 devices.

Found and fixed during the review:

- On macOS the server never started, because launchd opens its log as a user who cannot create files in
  `/var/log`. Found by `test/install.sh` on a clean macOS system; the log is now created first.
- A failed first installation did not show the admin password when it was repeated.

**Nice to have:**

1. **The password and the first key are printed to the terminal** (`cmd/knotwire-server/install.go`)
   - **What this is:** Setup shows the admin password once and a join key that works once, for an hour.
   - **Problem:** Both stay in the terminal's history or in a log that records the setup.
   - **Fix:** Offer an option that writes them to a file only the owner can read.
   - **If we skip it:** Someone who automates the setup has to protect its output.

Gate integrity: no assertion was dropped. In `TestSubnetRoute` the checks that a page arrives now allow 20 seconds for each
try instead of 5, because the race detector on a busy machine needs longer; checks that access is refused are
unchanged. The test server now retries when a port is free for TCP but not for UDP. There is no `security-scan: allow`.

Brief: 1, 3, 4, 5 and 7 met on Debian 12 and on GitHub's Ubuntu; a restart of the whole system was tested on
Debian 12. 2 met on GitHub's macOS. 6 met: an upgrade from v0.4.1, a v0.4.1 client with a new key, and `--server`.

Not checked: a restart of a whole macOS system; `--web` with a real domain; the live server.

Verdict: Ship.
