# LDAP session snapshot qualification — 16 December 2026

This closes the bounded P4-08b.3d.7a and .7a.tls children. P4-08b.3d.7, queued directory authority (.8), wider identity/failure qualification (.9) and Phase 4 remain open. This is a breakdown of existing directory concurrency acceptance, not another identity provider or an expanded SSO design.

## Problem and implementation

The previous LDAP request verifier read effective global roles, directory provenance and tenant roles separately. During concurrent directory reconciliation it could combine an older privileged role set with newer lower-privilege provenance. A deterministic adversarial-store test reproduced the defect before the fix: an obsolete administrator role survived the check.

`ReadDirectorySessionRoleState` now reads the enabled LDAP identity, effective global grants, directory-owned grants and active tenant grants in one PostgreSQL statement/MVCC snapshot, with a shared expiry observation time. It rejects an identity mismatch, disabled account, changed authentication provider and ambiguous provenance. The verifier compares current directory membership against that snapshot and returns only its effective roles. Independent administrator and tenant grants are retained. The server installs the verifier even when source-aware storage is unavailable, so that case denies LDAP sessions instead of omitting the guard. No schema migration was added.

This prevents a mixed database snapshot. It does not make an LDAP lookup and a database read one distributed transaction, establish immutable directory identity, or qualify LDAP-backed unattended execution.

## Tests and retained evidence

Local evidence directory: `tmp/local/patch-posture-demo/directory-session-20261216/` (ignored; do not commit runtime files, private keys or credentials).

| Evidence | Result |
| --- | --- |
| `before-fix.jsonl` | Expected regression failure: older Admin+Viewer returned instead of Viewer. |
| `auth-after.jsonl` | 13 test/subtest passes, zero failures; the real-directory test was initially skipped without its fixture setting. |
| `storage-after.jsonl` | Both directory reconciliation and session-snapshot PostgreSQL tests passed twice: four passes, zero skips/failures. |
| `tls-without-trust.jsonl` | Expected connection refusal: certificate signed by unknown authority; no group mutation occurred. |
| `tls-and-auth-final.jsonl` | Real LDAPS group-change test and session checks: 10 test/subtest passes, zero skips/failures. |
| `server-final.jsonl` | LDAP sign-in/account reconciliation and current-global-admin audit checks: 11 test/subtest passes, zero failures. |
| `build.log` | Candidate controlplane build succeeded. |

Focused Go commands used `-buildvcs=false -p 1 -json`. Test selections were `TestLDAPSession`/LDAP group-failure checks, `TestDirectoryRoleSourceReconciliationDedicatedPostgres|TestDirectorySessionRoleSnapshotDedicatedPostgres` with `-count=2`, `TestLDAPDisposableDirectoryGroupChange|TestLDAPSession` against the named LDAPS fixture, and server `LDAP|GlobalIdentityAuditRequiresCurrentGlobalAdmin`. Storage used `PATCH_SECURITY_TEST_DATABASE_URL` pointing only to `controlone_patch_security_test_directory_snapshot_20261216`. Real-directory tests used `CONTROLONE_DISPOSABLE_LDAP_URL=ldaps://phase4-directory:1636` and the isolated CA trust file. Database credentials are deliberately omitted here.

The storage test runs 30 role reconciliations alongside two readers performing 40 reads each. Each read must contain one complete old or new directory role set with the independent grant intact. Other checks cover source expiry, disabled/provider-changed/mismatched identities, ambiguous origins, unavailable storage and changed membership. `git diff --check` passed after the source changes.

## TLS repair and running version

The retained disposable directory certificate expired on 6 November. Its old configuration and PKI were preserved. A new lab-only CA/server certificate was generated for `phase4-directory`; its server certificate expires **17 December 2026 at 05:33:17 UTC**. Trust is supplied only to the isolated API/test processes. No system trust store, main backend trust configuration or certificate-verification bypass was used. A future rerun must renew this short-lived fixture when necessary.

Candidate SHA-256: `D3B7CD883A52DE57325BD11036DCC44EF818E610C6283370238636BF79EC80A4`.

The running candidate is `controlone-directory-snapshot-api-20261216`, localhost API `18445`, using the existing isolated database `controlone_ldap_demo_20261104`. UI `http://127.0.0.1:4175/console/` uses the existing Vite app with `CONTROL_ONE_API_URL=http://127.0.0.1:18445`. Directory container `controlone-ldap-isolated-20261104` has no published LDAP port. Main app `4173` and the Windows agent were not redeployed for this change.

## Live demonstration and repeat procedure

The native computer-use demonstration ran in the user's in-app browser, using the existing normal LDAP account and password from the private local credential inventory. Before switching, the isolated environment and reason were explained. Existing tabs were retained.

1. Open the isolated `4175/console/login` page and sign in as `reviewer@phase4.invalid`. The profile menu showed **CISO**, mapped from the real OpenLDAP `patch-reviewers` group. The account has no tenant assignments; the Control Room correctly showed **No tenants available**. No tenant access was added to force a pass.
2. Capture the group's original `member` values. Through an authenticated LDAP administrator connection with TLS verification enabled, replace only the disposable group's member with its existing lab administrator DN. `groupOfNames` requires a member, so this removes the reviewer without creating an invalid empty group. This directory change is the administrator action outside the browser.
3. In the same signed-in browser session, select **Profile → Account**. The app returned to sign-in with **“Directory access changed or could not be verified. Sign in again or contact your administrator.”** No fresh token, impersonation or database role edit was used to produce this denial.
4. Sign in again with the same reviewer account. The profile menu showed **VIEWER**. Open `4175/console/users`: the page displayed **“User administration is restricted”** and **“You don't have permission to manage users.”** The Viewer could not reach the user editor.
5. Restore the group's exact captured original membership and verify it with LDAP search. The reviewer is again a directory member. Sign out through the browser; the final selected lab tab is the login page. The stored lower role will be reconciled at the next normal sign-in. No new human account was created and no credentials inventory update was needed.

Screenshots were displayed live in chat. Writing a screenshot archive from the computer-use process returned EPERM; no saved local screenshot is claimed. The written walkthrough, test logs, candidate hash and captured group baseline retain the bounded evidence. No package installation, patch approval or independent organizational approval was part of this session-revocation check.

## Acceptance and next action

- [x] P4-08b.3d.7a: mixed-snapshot regression fixed, focused tests passed, candidate run and live membership downgrade/denial demonstrated.
- [x] P4-08b.3d.7a.tls: expired disposable TLS repaired; trusted success/untrusted rejection checked; old configuration retained.
- [ ] P4-08b.3d.7: immutable directory identity and the remaining parent concurrency/binding qualification.
- [ ] P4-08b.3d.8: current directory authority for queued approvals, scheduled dispatch and execution-start. Existing restrictions stay in place.
- [ ] P4-08b.3d.9: wider directory failure/collision/outage qualification and applicable execution-gate demonstrations.
- [ ] Overall P4-08b and Phase 4; actual organization/provider qualification and deferred host prerequisites remain open.

Next, review immutable identity binding under .3d.7 before changing queued authority restrictions. New commits require user review of the proposed files/message; this increment has not been committed or pushed. Preserve unrelated working-tree edits and the previously qualified provider-evidence UI changes.

## Proposed commit for review — not yet approved

Include these six Go files:

- `controlplane/internal/auth/ldap_session_guard.go`
- `controlplane/internal/auth/ldap_session_guard_test.go` (new)
- `controlplane/internal/auth/ldap_disposable_integration_test.go`
- `controlplane/internal/storage/directory_role_sources.go`
- `controlplane/internal/storage/directory_session_roles_test.go` (new)
- `controlplane/internal/server/server.go`

Include this new evidence document and only the relevant new LDAP status/handoff hunks from:

- `docs/patch-posture-phase-acceptance.md`
- `docs/current-work-handoff.md`
- `docs/patch-posture-organization-policy-2026-11-03.md`
- `docs/patch-posture-local-demo-baseline.md`
- `docs/patch-posture-phase4-governance-2026-11-02.md`
- `docs/patch-posture-end-to-end-review.md`
- `docs/patch-posture-verification-2026-10-21.md`

Review/stage documentation by hunk because these files also contain older work. Keep prior provider-evidence UI changes in their own reviewed commit. Exclude credentials, local certificates/private keys, runtime configuration, binaries, raw logs, databases, generated files, local Compose/data changes, unrelated APT edits and unrelated Login/styles/lockfile edits. No credential file is required for this fix.

Proposed message:

```text
fix(auth): read LDAP session authority from one snapshot

Prevent LDAP session verification from combining older privileged global
roles with newer directory provenance during concurrent reconciliation.
Read enabled identity, effective global grants, directory grants and active
tenant grants in one PostgreSQL snapshot with a common expiry timestamp.

Preserve independent grants and reject disabled, mismatched, ambiguous or
unavailable authority. Always install the LDAP verifier so missing
source-aware storage fails closed instead of bypassing the session guard.

Add deterministic privilege-race regression and dedicated PostgreSQL
concurrency/expiry/identity tests. Update the disposable LDAP integration
fixture for the coherent store interface.

Validate focused auth, storage and server checks, trusted/untrusted LDAPS,
and the built candidate. Demonstrate real directory group removal in the
isolated app: old CISO session rejected, fresh Viewer sign-in, Users access
restricted, original membership restored and reviewer signed out.

Record P4-08b.3d.7a and its TLS prerequisite as qualified. Keep immutable
directory identity, queued execution authority, actual-provider trust and
overall Phase 4 open. Main app deployment is not included in this result.
```
