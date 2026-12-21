# LDAP unattended-execution readiness — 16 December 2026

P4-08b.3d.8a is a bounded readiness/evidence correction under the existing queued-authority requirement. It does not qualify or enable LDAP-backed unattended execution. The parent .8 and Phase4 remain open.

## Problem and correction

LDAP identity readiness previously said it used an existing local/directory authorization path, while the role-source UI hid the unattended-authority panel unless `authentication_backed` was true. That omitted the actual restriction: stored LDAP permissions and successful interactive sign-in are insufficient for unattended scheduling or organizational execution.

Readiness now explicitly identifies `directory_backed` identities. It reports immutable binding separately and returns `configured=false` for LDAP even when an OIDC authority connection exists. It explains that directory authority at scheduling, dispatch and installation start is not qualified. This descriptive read does not contact the directory/provider, create a proof, issue an approval or change any grant.

Users → Edit Roles now shows LDAP **Unattended patch authority → Execution blocked**, **Directory identity binding → Retained/Not retained**, and **Unattended directory authority → Not qualified**. Successful LDAP migration affects the binding field only. The OIDC provider-decision link is omitted for LDAP so it cannot suggest that an OIDC receipt qualifies directory execution. Existing OIDC UI behavior is preserved. Local accounts do not receive the LDAP warning.

The scheduling and organizational owner/approver restrictions are unchanged. This increment contains no policy activation, new account, role grant, job dispatch, package installation or schema migration. Immutable binding, normal sign-in, installation approval and unattended authority remain separate facts.

## Validation and acceptance

Local ignored evidence folder: `tmp/local/patch-posture-demo/directory-identity-20261216/`.

- `ui-directory-readiness.json`:19 tests passed, including legacy/bound LDAP blocked views and existing role-source/migration UI behavior.
- `storage-readiness.jsonl`: new readiness test passed twice against the dedicated PostgreSQL database, covering legacy LDAP, immutable-bound LDAP, local and OIDC identities and zero provider calls. LDAP remains unconfigured even with the test OIDC authority client present.
- `storage-readiness-gates.jsonl`:54 test/subtest passes across two runs, zero failures/skips. Selectors: `TestAutomationScheduled(Rejections|AtomicDispatch)DedicatedPostgres|TestOrganizationExecutionRequiresIndependentCISOAndFreshBinding`, with `-count=2`. These cover the retained LDAP actor/owner/approver restrictions at scheduling, dispatch and start.
- `typecheck-readiness.log`, `lint-readiness.log`, `build-readiness.log` and `ui-build-readiness.log`: TypeScript, focused ESLint, Go candidate build and production UI build all exited0. ESLint reported only the existing configuration deprecation notice.

## Completed deployment and inbuilt-browser demonstration

The isolated API `controlone-directory-readiness-api-20261216` on18445 runs `controlplane-readiness`, SHA256 `E1F218C97A506F21F6F2663D43559D8BADEB9319B349983936D46B668FF54ECC`; health returned200. The existing isolated UI on4175 loaded the matching source. Main4173, the Windows agent and the existing startup scripts were unchanged. The prior sign-in candidate is stopped and retained; rollback is stopping this candidate and restarting the prior container on18445, without resetting the database.

On16December, the existing inbuilt-browser tab2 was used for a normal isolated administrator sign-in, then **Users → reviewer@phase4.invalid → Edit Roles**. The migrated account `bf2743db-8bfc-4032-92e3-c7571d6eeaa8` displayed **Execution blocked**, **Directory identity binding: Retained** and **Unattended directory authority: Not qualified**. The explanation explicitly separated successful sign-in/group reconciliation from unattended authorization. **Refresh role sources** retained the blocked result. No OIDC provider-decision link was offered for LDAP.

Opening **Default Admin → Edit Roles** showed the ordinary local role-source view without the LDAP warning. The reviewer panel was reopened and left visible in the preserved tab. No roles were saved, accounts created, authority granted or patch jobs submitted during this read-only demonstration. Live allowed/denied behavior here means authorized administrator access to accurate readiness evidence and a displayed execution restriction; actual scheduler/dispatch/start rejection was verified by the automated database tests, not by a live patch submission.

P4-08b.3d.8a is checked for this bounded implementation, tests, isolated deployment and live review. Overall directory supported-scope review, actual fresh LDAP authority at queued boundaries, wider failure cases and Phase4 remain open. This increment is uncommitted; review the proposed files and message before committing or pushing. Screenshots were not archived; the live UI observation and the retained test logs are the evidence.
