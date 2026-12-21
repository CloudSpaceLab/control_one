# Immutable LDAP identity — 16 December 2026

P4-08b.3d.7b qualifies immutable binding for **new LDAP accounts and their interactive sessions**. Legacy migration (.7c), queued authority (.8), broader failure/platform qualification (.9) and the parent identity/Phase 4 requirements remain open. This is part of the existing .7 identity requirement; multi-organization SSO is not reintroduced.

## Practical purpose and implementation

An email address can move from one employee to another. Matching roles or a successful password bind must not let the replacement person inherit the earlier person's Control One account and independent grants.

The LDAP provider now requires exactly one nonempty valid immutable identifier: OpenLDAP `entryUUID` (default) or AD's raw 16-byte `objectGUID`. Mutable mail/name/DN attributes cannot be configured as identity keys. The resulting `ldap:v1:` external ID hashes the directory scope, attribute name and canonical identifier. No password or bearer token is stored in that key.

The new source-aware directory resolver provisions by that key, serializes competing LDAP provisioning/rename transactions, refuses email collisions and never adopts an existing email-only LDAP account. A non-colliding email change for the same immutable identity preserves its user UUID and independent grants. Disabled/provider-changed identities are refused. The session guard compares the current immutable directory key with the key in the same coherent database snapshot as effective/source/tenant roles; equal role names alone cannot pass a different identity.

No schema migration is required: the existing unique `users.external_id` stores the key. Existing generic user-creation paths were not changed to silently migrate LDAP records. The email collision check serializes the LDAP resolver's callers; it is not a new universal email uniqueness constraint across every provisioning writer. Wider cross-writer lifecycle qualification stays in .9.

## Configuration and upgrade boundary

The following are public configuration coordinates, not credentials:

```yaml
ldap:
  identity_attr: entryUUID # OpenLDAP; objectGUID for AD
  directory_id: corporate-directory # stable scope assigned by the operator
```

If `directory_id` is omitted, the exact configured LDAP URL plus user base DN supplies the scope. Set a stable explicit value **before first provisioning** if endpoints will change. Changing the scope/identifier attribute later changes the identity key and requires a reviewed migration; do not reuse one scope for unrelated directories. The bind identity must be allowed to read the identifier. Missing, unreadable, invalid or multi-valued identifiers fail closed.

**Do not roll this candidate into existing LDAP installations until .7c is complete.** Email-only legacy accounts are deliberately refused; possession of their current email/password does not authorize adoption of historical permissions. Main4173 has not received this candidate. The existing local password and SSO paths are not migrated. AD binary parsing is unit-tested; no real AD deployment is qualified by the OpenLDAP lab.

## Tests and running version

Ignored evidence directory: `tmp/local/patch-posture-demo/directory-identity-20261216/`.

| Evidence | Result |
| --- | --- |
| `auth.jsonl` | 16 test/subtest passes; the initial real-directory check was skipped until explicitly enabled. Zero failures. |
| `real-ldap.jsonl` | 13 passes, zero failures/skips, against the real TLS-protected OpenLDAP fixture. |
| `server.jsonl` | 12 passes, zero failures: LDAP account/sync guards, immutable binding refusal before role reconciliation and current-global-admin audit authorization. |
| `storage.jsonl` | Four dedicated PostgreSQL tests twice: eight passes, zero failures/skips. |
| `build.log` | Candidate controlplane built successfully. |

Commands used `go test -buildvcs=false -p 1 -json`: auth `-run LDAP`; real LDAP `-run "LDAPDisposable|LDAPImmutable|LDAPSession"`; server `-run "LDAP|GlobalIdentityAuditRequiresCurrentGlobalAdmin"`; storage `-run "TestDirectory(ImmutableIdentity|DifferentSubjectsCannotClaimSameEmail|SessionRoleSnapshot|RoleSourceReconciliation)DedicatedPostgres" -count=2`. Storage used only `controlone_patch_security_test_directory_snapshot_20261216`. Connection credentials are not reproduced here.

Tests cover immutable UUID/GUID decoding and directory separation; changed/legacy identity with identical role names; missing/invalid identifiers; independent grants surviving rename; disabled accounts; eight concurrent repeated logins; two distinct subjects competing for one email; and the prior coherent-snapshot concurrency checks. `git diff --check` passed. No new UI source was changed in this increment.

Candidate SHA256: `3B11559351A3F2CF7250B7CF0D0B270C79BE64698B6024D968E7C3E13B8FE99F`.

Isolated app4175 uses API18445 in `controlone-directory-identity-api-20261216`, existing isolated DB `controlone_ldap_demo_20261104`, the existing configuration and verified lab CA. Health returned200. The previous `controlone-directory-snapshot-api-20261216` is stopped and retained for rollback; stop the new candidate before restarting it to release18445. The main4173 backend and Windows agent were not redeployed. The current lab server certificate still expires17December05:33:17UTC.

## Live in-app demonstration

The environment was announced before switching to4175. Normal directory password sign-in was used; no fabricated sessions, impersonation, direct role edits or new administrator privileges were used. The directory administrator's actions were performed over verified LDAPS outside the browser, as in a real organization.

1. Create two disposable `inetOrgPerson` directory records under the existing lab people OU: `identity-reviewer-20261216` and `identity-replacement-20261216`. Generate separate passwords and update the existing local `tmp/local/credentials.json` inventory privately. Neither user has tenant assignments or reviewer/admin group membership.
2. Sign in through4175 as `identity-reviewer@phase4.invalid`. Profile showed **VIEWER**. The normal login provisioned user **64e1b475-bebc-4a23-95c2-f678ed1697d3** with a `ldap:v1:` key. The empty tenant view was expected; no tenant access was manufactured.
3. In LDAP, change the original person's mail to `identity-reviewer-renamed@phase4.invalid`, then give the original email to the replacement person's distinct directory entry. Update both matching credential inventory entries. Their immutable entry identifiers and passwords remain unchanged.
4. In the original browser session, open **Profile → Account → Refresh account**. Navigation initially displayed the cached account view; the explicit current-authority refresh returned to sign-in with **“Directory access changed or could not be verified.”** Server evidence identified **“LDAP immutable identity changed or requires review.”** Both directory people had Viewer roles, so this exercised identity mismatch rather than a role difference.
5. Sign in using the reassigned original email and the replacement person's correct password. The browser displayed **“invalid credentials.”** The server recorded the source-review refusal after successful directory authentication. No account or role reconciliation was performed for that attempt.
6. Sign in as the original person using its new email and original password. **My account** showed the new email and Viewer; **Refresh account** succeeded. Read-only database evidence confirmed the exact same UUID64e1b475-bebc-4a23-95c2-f678ed1697d3. No old account was merged or replaced.
7. Sign out normally. Tabs remain open. Browser password-save prompts were dismissed without saving passwords. The two directory test records remain for repeatable testing and their current credentials are retained only in the existing local inventory. The original earlier `reviewer@phase4.invalid` fixture was not modified by this scenario. No packages were installed or approvals created.

Screenshots were displayed live in chat; no local screenshot archive is claimed. Raw logs and the local directory setup helper are ignored runtime evidence, not files to publish. The credential inventory is already tracked in this repository; its new working-secret changes are intentionally excluded from the proposed source commit unless separately reviewed and approved.

## Acceptance and next work

- [x] .3d.7b: bounded new-account/session immutable binding implemented, tested and demonstrated.
- [ ] .3d.7c: authorized, audited migration of existing email-only LDAP accounts, preserving grants and refusing collisions. This is the next identity-first task and a rollout prerequisite, not an optional external organization decision.
- [ ] .3d.7 parent, queued authority .8, wider failure qualification .9, P4-08b and Phase4.

Approved prior snapshot commit **bfe0a091c9c8da3bba0f0388f6833ee303dd6b08** was committed/pushed and verified against GitHub on16December. This subsequent immutable-identity increment is **uncommitted** and needs its own file/message review before publishing. Prior uncommitted provider-evidence UI work and unrelated dirty files remain preserved.
