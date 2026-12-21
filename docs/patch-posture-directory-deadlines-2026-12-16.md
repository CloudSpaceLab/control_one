# Directory request deadlines and recovery — 16 December 2026

This is P4-08b.3d.9a, a breakdown of existing directory outage/failure acceptance. Parent .9, queued authority .8 and Phase4 stay open. Implementation and focused verification are in progress; this document does not yet claim a deployed or live-demonstrated pass.

## Practical problem and correction

A directory server may accept a connection but stop answering. The old LDAP implementation accepted the HTTP request context but did not use it for networking. Its per-message timeouts could also restart at each bind or search. Cancellation of the caller did not reliably release the socket.

Both password sign-in and the current-directory session check now use one configured total timeout. TCP dialing, LDAPS handshakes, StartTLS, service/user binds and searches share that budget. Caller cancellation closes the underlying socket, including during TLS negotiation. A completed role lookup is rejected if the request context has already expired. TLS hostname/certificate validation is retained; TLS1.2 is the minimum. Existing configured skip-verification behavior is not newly enabled or qualified by this change.

This does not change group-to-role mappings, grant ownership, directory identity, passwords, policy activation or queued execution permission. In particular, LDAP-backed unattended patch execution remains blocked.

## Verification

Ignored local evidence folder: `tmp/local/patch-posture-demo/directory-identity-20261216/`.

- `auth-deadline-real.jsonl`:76 test/subtest passes, zero failures/skips, two runs with the trusted disposable OpenLDAP fixture enabled. Includes 18 stalled-socket combinations (login/session × LDAP/LDAPS/StartTLS × cancellation/caller deadline/configured deadline), pre-cancelled requests, and a multi-message test whose individually timely replies exceed the total budget. Existing directory identity/group/session regressions also passed.
- `server-deadline.jsonl`: affected LDAP and directory migration API tests; result pending.
- `build-deadline.log`: isolated backend candidate build; result pending.

Commands: `go test -buildvcs=false -p 1 -json ./controlplane/internal/auth -run LDAP -count=2` with the explicit disposable LDAPS fixture and its local CA; `go test -buildvcs=false -p 1 -json ./controlplane/internal/server -run "LDAP|DirectoryMigration"`; `go build -buildvcs=false -p 1 -o .../controlplane-deadline ./controlplane/cmd/controlplane`.

Stalls and cancellation are exercised by real loopback sockets in automated tests. The live outage demonstration will separately show user-visible refusal and recovery using the real isolated directory. It must not be described as proof that the browser itself simulated every network fault.

## Live workflow and deployment

Pending: deploy the verified candidate only to the retained4175/API18445 isolated environment; verify health/hash; normal existing LDAP reviewer sign-in and account refresh; make only the disposable directory unavailable; show current-account refusal and failed new sign-in; restore the same directory; fresh sign-in/account refresh succeeds with unchanged identity and no manufactured grants. Preserve tabs, main4173, agent enrollment, directory membership and existing startup scripts.

## Remaining acceptance

- [ ] .3d.9a deployed and live-demonstrated deadline/outage correction.
- [ ] .3d.7 supported-scope/caller review, .8 fresh queued authority and .9 broader fault qualification.
- [ ] Actual organizational identity-provider/trust/production host prerequisites and the remaining Phase4 operating-policy requirements.
