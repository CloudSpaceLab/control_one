# Identity-bound LDAP sign-in reconciliation — 16 December 2026

P4-08b.3d.7d is a breakdown of existing directory identity/concurrency acceptance. It does not enable LDAP-backed unattended patch execution or close the full Phase4/identity parent.

## Gap and implementation

Sign-in previously resolved the immutable directory account, then reconciled roles using only its user UUID, then separately reread effective roles. An intervening rename/binding change could invalidate the identity assumptions before the role write; a separate readback could also describe another reconciliation rather than the just-saved result.

`ReconcileDirectorySignIn` now requires the verified immutable key and email. Under the existing account row lock, it verifies those coordinates, LDAP provider and enabled status before modifying any source. It preserves independent administrator sources, projects effective grants, reads the same coherent global/directory/tenant-role snapshot inside the transaction and returns it only after successful commit. The login handler uses this returned snapshot instead of a later `ListUserRoles` call. Missing source-aware support still refuses sign-in. The legacy internal reconciliation method remains available for existing non-login callers/tests; the login path cannot choose its unbound overload.

This binds the database write to verified account coordinates. It is not a distributed transaction with LDAP and does not make older directory observations fresh forever; per-request directory/session rechecks and existing queued-execution restrictions remain essential. Identity changes after the transaction commits are checked at subsequent authorization boundaries.

## Focused tests and candidate

Ignored evidence directory: `tmp/local/patch-posture-demo/directory-identity-20261216/`.

- `storage-signin.jsonl`: 14 passing runs (seven dedicated PostgreSQL tests twice), zero failures/skips. Includes the new `TestDirectorySignInBindingDedicatedPostgres` and existing identity/reconciliation/migration checks. Wrong/empty key/email cannot rewrite grants; a waiting stale sign-in is refused after a locked rename commits; the new email succeeds and retains the independent Operator grant; disablement is refused.
- `server-signin.jsonl`: 12 passing test/subtest checks for server LDAP/directory-migration behavior, zero failures/skips.
- `auth-signin.jsonl`: 17 passing LDAP test/subtest checks with the real verified-TLS fixture enabled, zero failures/skips.
- `build-signin.log`: candidate backend build passed. SHA256 **5625CC59B440206B5862BCBEB6CE127661D0A2F71B5D2A336964C121F869AAE6**.

Commands: `go test -buildvcs=false -p 1 -json ./controlplane/internal/server -run "LDAP|DirectoryMigration"`; storage selector adds `SignInBinding` to the existing dedicated database selection and uses `-count=2`. Storage tests use only `controlone_patch_security_test_directory_snapshot_20261216`. No production database fault injection or browser-injected race is claimed. No UI source/schema migration was introduced in this increment, so unchanged UI test/type/lint/build checks were not repeated.

## Acceptance evidence

P4-08b.3d.7d is checked after the tests/build and live evidence below. Existing migration .7c was already qualified separately and was not repeated as a new migration. Parent directory/supported-scope review, queued authority .8, wider failure qualification .9 and Phase4 remain open.

## Running version and live inbuilt-browser evidence

The verified candidate above runs as `controlone-directory-signin-api-20261216` on loopback18445 behind the existing UI4175, using the retained isolated config/database/CA. Previous migration/identity/snapshot containers are stopped and retained for rollback; stop the new candidate before starting an older one on18445. No enrolled agent, main4173 backend, system trust or Windows service was changed. No new account/password or package action was needed. The lab certificate still expires17December05:33:17UTC; reruns must renew the fixture as appropriate without skipping verification.

1. Reused the user's retained inbuilt-browser tab2, initially showing the migrated reviewer's restricted Users page. Announced4175 as isolated before the demo; no extra demo tab was created.
2. Signed out and signed in normally as `reviewer@phase4.invalid` using the existing private local credential inventory. The new backend's transactional sign-in path completed; Profile and My account showed **CISO** from current directory membership. User administration remained restricted.
3. Through verified LDAP administration outside the browser, temporarily replaced only the existing disposable `patch-reviewers` group's member with its existing administrator DN. This removes the reviewer while keeping `groupOfNames` valid. The exact original membership was already captured and checked before reuse.
4. Clicked **My account → Refresh account** in the same CISO session. The inbuilt browser returned to sign-in with **“Directory access changed or could not be verified. Sign in again or contact your administrator.”** No token was replaced or fabricated to produce the denial.
5. Signed in again with the same reviewer password. **My account** showed **VIEWER**, proving a fresh sign-in reconciles and returns the reduced permissions on this candidate.
6. Restored the exact original directory member `uid=reviewer,ou=people,dc=controlone,dc=invalid` and verified it by LDAP search. Read-only database checks confirmed accountbf2743db-8bfc-4032-92e3-c7571d6eeaa8 retains its immutable `ldap:v1:` key and stored Viewer/directory/no-expiry projection from the last sign-in. The restored group will reconcile on next normal sign-in; no direct role edit was used for cleanup.
7. Signed out through the browser. The tab remains open at4175/console/login, with prior user tabs preserved. No local screenshot archive is claimed; visible browser states and this written evidence document the workflow.

The locked-rename concurrency scenario and preservation of an independent Operator grant are dedicated PostgreSQL test evidence, not live LDAP race injection. The live test qualifies normal sign-in/current membership integration and fail-closed session recheck only. The code does not establish atomicity between the external directory and database or qualify unattended execution.
