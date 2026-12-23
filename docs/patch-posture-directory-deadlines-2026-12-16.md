# Directory request deadlines and recovery — 16 December 2026

This records the completed P4-08b.3d.9a outage and recovery check from 16 December. Parent .9, queued authority .8 and Phase 4 stay open.

## Practical problem and correction

A directory server may accept a connection but stop answering. The old LDAP implementation accepted the HTTP request context but did not use it for networking. Its per-message timeouts could also restart at each bind or search. Cancellation of the caller did not reliably release the socket.

Both password sign-in and the current-directory session check now use one configured total timeout. TCP dialing, LDAPS handshakes, StartTLS, service/user binds and searches share that budget. Caller cancellation closes the underlying socket, including during TLS negotiation. A completed role lookup is rejected if the request context has already expired. TLS hostname/certificate validation is retained; TLS1.2 is the minimum. Existing configured skip-verification behavior is not newly enabled or qualified by this change.

This does not change group-to-role mappings, grant ownership, directory identity, passwords, policy activation or queued execution permission. In particular, LDAP-backed unattended patch execution remains blocked.

## Verification

Ignored local evidence folder: `tmp/local/patch-posture-demo/directory-identity-20261216/`.

- `auth-deadline-real.jsonl`:76 test/subtest passes, zero failures/skips, two runs with the trusted disposable OpenLDAP fixture enabled. Includes 18 stalled-socket combinations (login/session × LDAP/LDAPS/StartTLS × cancellation/caller deadline/configured deadline), pre-cancelled requests, and a multi-message test whose individually timely replies exceed the total budget. Existing directory identity/group/session regressions also passed.
- `server-deadline.jsonl`: 12 LDAP and directory migration API test/subtest passes, zero failures or skips.
- `build-deadline.log`: candidate backend build passed. SHA256 `4872B865246680AFF1664BA92E8009E7A89450ECE4922695208150C0A2492822`.

Commands: `go test -buildvcs=false -p 1 -json ./controlplane/internal/auth -run LDAP -count=2` with the explicit disposable LDAPS fixture and its local CA; `go test -buildvcs=false -p 1 -json ./controlplane/internal/server -run "LDAP|DirectoryMigration"`; `go build -buildvcs=false -p 1 -o .../controlplane-deadline ./controlplane/cmd/controlplane`.

Stalls and cancellation were exercised by real loopback sockets in automated tests. The live demonstration separately showed user-visible refusal and recovery using the isolated directory.

## Live workflow and deployment

On 16 December, the verified candidate returned HTTP 200 on isolated API port 18445 behind UI port 4175. In the same inbuilt-browser tab, the existing LDAP reviewer signed in and refreshed **My account**, which showed CISO. Stopping the disposable directory caused account refresh to return to sign-in with **Directory access changed or could not be verified**. A fresh sign-in was refused.

Restarting the container alone left LDAP unavailable because its entrypoint runs `sleep infinity`. Starting the retained `slapd` service with its existing TLS configuration restored access. The same reviewer signed in and refreshed the account again with CISO. No permissions were added. This records the 16 December runtime and demo. A new run requires checking the lab certificate and service health again.

## Remaining acceptance

- [x] .3d.9a deployed and live-demonstrated deadline/outage correction.
- [ ] .3d.7 supported-scope/caller review, .8 fresh queued authority and .9 broader fault qualification.
- [ ] Actual organizational identity-provider/trust/production host prerequisites and the remaining Phase4 operating-policy requirements.
