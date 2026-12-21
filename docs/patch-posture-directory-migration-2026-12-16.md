# Legacy LDAP migration — 16 December 2026

P4-08b.3d.7c is **checked for the declared isolated LDAP migration workflow** after the live inbuilt-browser demonstration on16December. The earlier user-requested deferral was subsequently revoked by an explicit request to perform the demo. Broader directory identity/failure/queued execution and Phase4 remain open; no main deployment or production-provider qualification is implied.

## Implemented workflow

Users → Edit Roles exposes **Review legacy LDAP account binding** only for an eligible existing LDAP account. A current global administrator checks the configured directory over the existing verified LDAP connection. The app displays account email, current directory DN and immutable key. The reviewer must independently establish that this directory person owns the existing account, enter a reason and explicitly authorize preservation of existing grants. Email possession alone is not authorization.

The POST path rereads the current directory key and account revision. The transaction serializes directory provisioning, locks actor/target in stable order, rechecks current enabled global administrator authority, refuses self-migration/stale review/subject or email collision, binds the immutable key, preserves existing grant deadlines, records before/after audit evidence and revokes existing sessions atomically. Existing directory/administrator sources retain their ownership; explicitly retained unknown/provisioning grants become administrator-owned. Ambiguous mixed origins are refused. Local password, disabled and already-bound accounts are ineligible. No new schema migration is needed; existing migration-audit/session tables are used.

The review is against current directory evidence and database state at their respective observations, not an atomic distributed transaction with LDAP. Wider authority/failure qualification remains open in .3d.8/.9. Main4173 has not received this candidate.

## Completed validation before the deferred demo

Ignored local evidence: `tmp/local/patch-posture-demo/directory-identity-20261216/`.

- `ui-migration-final.json`: 17 focused UI tests passed, including explicit acknowledgement/reason, current evidence, stale async response suppression and fresh review after refusal.
- `server-migration.jsonl`: 14 API/auth test/subtest passes.
- `auth-migration-final.jsonl`: 17 LDAP test/subtest passes with the real TLS fixture enabled; zero skips.
- `storage-migration.jsonl`: dedicated PostgreSQL tests passed for identity/grant/deadline preservation, collisions, stale reviews, expired authority and session revocation. Additional rollback/ineligible tests are being qualified below; use the latest file rather than earlier counts.
- `typecheck-final.log`, `lint-final.log`, `ui-build-final.log`: TypeScript, scoped lint and production UI bundle passed. The initial async-cleanup lint warning was fixed and affected UI tests rerun. An initial storage assertion was corrected to the existing nil-session revocation contract; final tests check actual session absence.
- `build-migration.log`: backend candidate built successfully. SHA256 `57E591347D8DC44084BA0EB46F9859BA111F8899007A5816610E31327CD8F77D`.

Running candidate last verified: `controlone-directory-migration-api-20261216`, loopback18445, UI4175, isolated DB `controlone_ldap_demo_20261104`; health200. Earlier snapshot/identity candidate containers are stopped/retained. Current lab certificate expires17December05:33:17UTC; renew the fixture when needed, never skip certificate verification. Automated database tests use only `controlone_patch_security_test_directory_snapshot_20261216`, not the running lab or main database.

## Additional failure qualification (.7c.1)

A temporary trigger in the dedicated test database rejects the audit insert for exactly the generated test user. The regression must verify that the failed transaction leaves the legacy identity/revision, exact grant snapshot, session and audit count unchanged. The trigger/function is removed after the check and by test cleanup. The same test then verifies a successful migration, unchanged independent deadline, revoked prior session and correct audit actor. No failure injection is performed in the browser, main database or live directory.

API checks also reject a stale revision and missing explicit grant-preservation acknowledgement before any migration write. Local-password, disabled and already-bound accounts are covered as ineligible. The checklist child is automated evidence only; the parent still requires the deferred live demonstration.

Final .7c.1 result: `storage-migration.jsonl` contains **12 passing test runs** (six tests twice), zero failures/skips; `server-migration-failure.jsonl` contains **two passing tests**, zero failures/skips. The tests used the existing focused commands with `TestDirectoryMigrationRejectsIneligibleAccountsDedicatedPostgres` added to the storage selector and server `-run "DirectoryMigration|LDAPImmutableBinding"`. The first additional rollback run passed; a subsequent collection failure from an identical duplicate test declaration was corrected, and the complete affected database selection passed afterward. Database catalog verification reported **zero** `directory_migration_failure_%` triggers. Focused `git diff --check` passed. Only tests/docs changed in this increment, so prior production build/UI checks were not repeated and the running candidate was not redeployed.

- [x] .7c.1 automated failure qualification.
- [x] .7c live administrator review, audit/deadline inspection and migrated-user sign-in completed subsequently; see the live evidence below.
- [ ] Parent directory identity, queued authority and overall Phase4.

## Live acceptance procedure

1. Use the isolated4175 normal administrator account and existing legacy `reviewer@phase4.invalid`; inspect role/source/deadline baseline first.
2. Open Users → Edit Roles → Check current directory identity. Explain the DN/key and independently verified ownership; do not make an email-based assumption.
3. Demonstrate required reason/acknowledgement controls and complete the reviewed migration with a normal independent administrator.
4. Verify the attributed audit record, retained account UUID, source ownership and exact deadlines; prior sessions must be revoked.
5. Sign in normally as the migrated LDAP reviewer; verify current directory roles and restrictions. Retain evidence and update .7c only after all required checks pass.

The new migration source/UI work and immutable-binding follow-up remain uncommitted. Existing private credentials and unrelated dirty files are excluded from publishing pending file/message approval. Branch remains `0y3/Me/patch-posture-review`; approved prior snapshot commit `bfe0a091` was pushed and verified earlier. Phase4 and the identity parent remain open.

## Completed inbuilt-browser demonstration

On16December the inbuilt-browser connection became available. The stopped4175 Vite frontend was restarted using its existing startup command and API18445 setting; no script, main backend or Windows agent was changed. A failed-navigation error tab was not used for evidence. The working Control One tab was kept open. Earlier Chrome/native attempts did not perform a migration and are not claimed as acceptance evidence.

1. Signed in normally as the **isolated** `admin@local` account. The credential inventory contains a separate main account with the same email; its unsuccessful login attempt was corrected by choosing the existing record explicitly associated with4175. No password was changed, printed or newly created.
2. Opened Users → existing `reviewer@phase4.invalid` → Edit Roles. Baseline account UUID **bf2743db-8bfc-4032-92e3-c7571d6eeaa8**, old key `ldap:reviewer@phase4.invalid`, grant **Viewer/directory/no expiry**, assignment **51e86201-be75-4089-8529-fa41c2c7d4de**.
3. Clicked **Check current directory identity**. Verified the retained disposable directory entry `uid=reviewer,ou=people,dc=controlone,dc=invalid` and key `ldap:v1:556dbde125cd4cf3962d9efd8bb3cc2353e7ccb3d24b7cc4c88b5d31db6b749d`. Apply was disabled initially and remained disabled after a reason alone. The independent Admin explicitly acknowledged same-person ownership and preserving deadlines; Apply became enabled.
4. Applied the reviewed migration. The user row changed to the immutable key with the same UUID. Source controls retained Viewer/directory/no expiry; the enclosing role editor correctly disabled stale role-list saves until reopened. No role checkbox or grant was added as part of migration.
5. Opened Audit → **Global identity & roles** → the newest `USER.AUTHENTICATION_IDENTITY.MIGRATE` → View metadata. Receipt **18b6df5f-54f3-4019-9555-cf8ca01a8736**, recorded **2026-12-16 18:18:21.808526 UTC /19:18:21 Lagos**, identifies Admin actor **5143f436-b123-4398-af86-0d5ea5471f08** and reviewer target. Before/after grant arrays are identical, including assignment ID/source/null deadline and recorded reason. Read-only database verification returned `previous_grants=current_grants=true`.
6. Read-only session verification found **nine** reviewer sessions issued before migration and **zero** of those unrevoked. Session tokens were never read or fabricated. Revocation of a live held pre-migration token is automated test evidence; no such token was replayed in this browser demo.
7. Signed the Admin out normally and signed in as the migrated reviewer with its existing directory password. Profile showed **CISO**, which is the current real directory group mapping; directory reconciliation happens at fresh sign-in and is separate from migration-time preservation of the stored Viewer grant. The same account UUID remained. Direct navigation to Users displayed **User administration is restricted / You don't have permission to manage users**.
8. Left the inbuilt browser on that restricted Users page as the requested visible result. No new accounts, credentials, tenant grants, package actions or patch approvals were created for this migration demo. Existing tabs were preserved. The earlier .7b lab credential records remain unchanged.

The live baseline had no independent administrator grant or finite expiry, so preservation of overlapping independent grants/finite deadlines, collisions and failed writes is supported by the dedicated automated tests, not claimed as a live mutation. UI screenshots were not archived; the browser state and written receipt details above are the live evidence. The bounded .7c requirement is complete; wider identity/queue/failure/platform qualification remains open.
