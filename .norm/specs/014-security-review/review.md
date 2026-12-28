Round: 1
Commit: cffc4a551cc522777f281df49e36ccfeca946d74

What this change does: It limits how often a device can try the admin password, keeps the local admin page
to admin actions, and builds with a current Go version and current libraries. It also closes a gap when settings
are saved with sudo, pins the workflow actions and cleans text before it is printed.

Assumed load: one server with about 1000 devices, as in `test/load`.

**Nice to have:**

1. **Correct sign-ins are not limited** (`internal/control/admin.go`, `sign-in`)
   - **What this is:** The server counts wrong passwords only.
   - **Problem:** Someone who knows an account's password can sign in again and again and slow down others.
   - **Fix:** Count all sign-ins of a device against a higher limit.
   - **If we skip it:** The owner has to suspend such an account by hand. Recorded as finding 9.

Gate integrity: `limit_test.go` moved to `internal/limit`, and its check of addresses to
`internal/admin/client_test.go`; no assertion was dropped. `.norm/memory/verify.json` is new. Acceptance item 2
of the Brief changed by a decision of the owner, which is noted there. There is no `security-scan: allow`.

Brief: 1 met (`findings.md`). 2 met as changed. 3 met: the high and the medium finding are fixed.
4 met: tests, race detector, vulnerability check, `norm security` and `test/nat.sh` pass.

Not checked: `test/service.sh` and the live server. The change of the file's owner under sudo has no test.

Verdict: Ship.
