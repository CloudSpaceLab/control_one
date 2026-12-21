# Provider authority evidence review — 15 December 2026

This increment addresses P4-08b.3d.6a.3p.3e.4a and its two discovered evidence-presentation subchecks. It improves review of retained decisions; it does not enable an identity provider or unattended patch execution.

## Practical purpose and implementation

An administrator investigating an SSO-backed patch refusal needs the exact identity's provider decisions, rather than unrelated tenant audit events. In Users & Roles → Edit Roles, **Unattended patch authority → Review this identity's provider decisions** now opens Audit with global identity scope, the exact user UUID and action `identity.execution_authority.check` selected from the first request. The link uses the configured console base path.

Audit accepts only the supported global scope and this explicitly supported action from these URL parameters. Backend current-global-admin authorization remains mandatory. The selected action stays visible even if no matching decisions exist. Help text distinguishes historical allowed snapshots from actual local authorization, installation and promotion; no entries does not imply permission. Dropdown labels are associated with their controls. Identity resource UUIDs are displayed as identity evidence instead of misleading session-investigation links, with the complete UUID available in the title and CSV export.

## Isolated test records and environment

- Separate database: `controlone_patch_security_test_authority_review_20261215`, copied from the previously existing isolated SSO demonstration database, not the main database.
- Existing production integration test: `TestExecutionAuthorityScheduleDispatchStartRevocation`, using a real isolated HTTPS authority endpoint and real PostgreSQL transactions. It passed without skipping.
- The test retained nine authority receipts for identity `39e77a81-17fc-498a-a63c-ff16ff09d2ea`: six `provider_snapshot_allowed` and three `provider_check_denied`. It tests refusal when unconfigured, revocation at dispatch/start, duplicate dispatch and removal of local grants despite provider permission.
- Synthetic scheduling/node/job records belong only to this test database. No enrolled agent connects to it; no real package is installed. The synthetic authority identity ends with no effective roles and has no interactive login credential. No new sign-in credentials were created, so the credential inventory was not changed.
- Read-only UI review: `http://127.0.0.1:4180/console/`, API `127.0.0.1:18458`, container `controlone-authority-review-api-20261215`. API uses the existing `controlplane-direct-window-20261215` binary. Main UI4173/backend and enrolled agents were not reconfigured.
- This review API has no enabled execution-authority connection. Its displayed configuration is deliberately distinct from retained checks performed by the integration test's temporary HTTPS client. This is not a live configured provider dispatch/install demonstration or an actual organization sign-off.

## Validation

Run from `ui`:

```text
node node_modules/vitest/vitest.mjs run src/features/patch-management/GlobalRoleSources.test.tsx src/pages/Audit.test.tsx src/pages/Users.test.tsx --maxWorkers=1 --minWorkers=1
node node_modules/typescript/bin/tsc --noEmit
ESLINT_USE_FLAT_CONFIG=false node node_modules/eslint/bin/eslint.js src/features/patch-management/GlobalRoleSources.tsx src/features/patch-management/GlobalRoleSources.test.tsx src/pages/Audit.tsx src/pages/Audit.test.tsx
```

The initial audit-navigation run passed 32 tests with zero failures/skips; the subsequent presentation run below passed 33. Final TypeScript passed. Scoped lint passed with no source warnings/errors; the repository's ESLint configuration-deprecation notice remains. The production Vite bundle built successfully into the isolated evidence folder, without replacing the main served assets. The first navigation test exposed missing dropdown label associations, which were fixed and retested. The first live receipt review exposed identity UUIDs classified as sessions; the fix was tested for both user and identity resources, then the same live review resumed.

## Normal-account live demonstration and repeat guide

1. Open the isolated UI4180 and sign in normally as the existing isolated Default Admin. Use that lab's retained credentials; the main deployment's password differs. No password reset, token pasting, impersonation or permission grant was used.
2. Profile menu → Users & roles → **Authority contract fixture → Edit Roles**. The account correctly has no effective roles after the test removed them; provider binding is retained, connection unconfigured and unattended execution blocked.
3. Click **Review this identity's provider decisions**. Audit opens with global scope, exact identity and provider-check action, showing nine matching rows.
4. Expand the first two **View metadata** controls. One shows `provider_snapshot_allowed`, boundary `start`, and the explicit requirement for a separate authorization transaction. The other shows `provider_check_denied` with revoked/denied detail. Both retain decision ID, reference, tenant, observation and expiry. These are historical, short-lived decisions, not reusable authorization.
5. Export the current filtered page. The actual downloaded CSV contained all nine matching events. SHA-256: `1f571d6b146387a56fbce735fd8f23d93769d83653bef3953b44159e9b1e0627`.
6. Sign out and sign in normally as the existing isolated Default Operator. Returning to the exact evidence URL shows **Global audit access restricted**, unavailable counters, zero metadata controls and disabled export. Tenant Operator authority does not grant global identity audit access.
7. Sign out, return as Admin, and follow the same link from the existing SSO Viewer. That identity has no matching receipts: the action filter remains selected, the table says no audit entries and export is disabled. The help text explicitly avoids treating absence as permission.
8. Use Search to return to the fixture identity. Nine records return and no SESS links remain. The isolated browser is left on this review view for inspection.

The same new link was then verified in the main app on port4173, using its existing Admin session and SSO Viewer record. It opened the exact global/action/identity filters and truthfully displayed zero matching receipts. The main API/provider settings and live identities were unchanged. Both the main empty-evidence view and isolated nine-receipt view remain open.

The same new link was then verified in the main app on port4173, using its existing Admin session and SSO Viewer record. It opened the exact global/action/identity filters and truthfully displayed zero matching receipts. The main API/provider settings and live identities were unchanged. Both the main empty-evidence view and isolated nine-receipt view remain open.

The live browser review performed reads, export and normal sign-in/sign-out only. It did not submit a patch, change policy/grants or obtain a new authority decision. The allow/deny decisions were produced by the production storage test described above, not by the browser review. The synthetic fixture is separate from actual customer/provider qualification.

## Role-source presentation follow-up

The user requested a clearer Global role sources panel and explained that tab switches were confusing. They then explicitly asked to keep the tabs open and explain the environment instead. No tab was closed. AGENTS.md and the handoff retain that presentation preference.

The dark theme's elevated color contains alpha, which allowed background page content to show through the modal. Users.tsx now uses opaque surface backgrounds on the modal and sticky header, rounded corners and a compact readable title. GlobalRoleSources uses a solid panel surface and structured authority card: a blocked/fresh-authorization badge, separate Provider binding and Authority connection facts, and a button-style audit link. The badge never represents configuration as permission. Review reason/deadline fields appear only when a legacy/admin-source action or reviewed identity migration is available; independent role-edit and backend enforcement behavior is unchanged.

Validation after this change: **33 focused tests passed, zero failures/skips**, including configured-but-not-authorized presentation and source-mutation safeguards. Final TypeScript, scoped lint across the five affected UI files and the production bundle passed. `ui-presentation-tests.json` and `ui-presentation-build.log` retain these latest results.

Live main-app demonstration on **4173**, using the existing Admin session:

- Open the existing SSO Reviewer's Edit Roles. Dark modal/header computed backgrounds are opaque `rgb(10, 10, 15)`; page content no longer bleeds through. The card shows Execution blocked, Retained binding and Not configured connection, with a distinct audit action and no unused review-reason field.
- Cancel without saving, switch to light mode and reopen the same identity. Modal/header backgrounds are opaque `rgb(255, 255, 255)`; the same restrictions and zero reason fields remain. Screenshots of both themes were displayed in chat.
- Cancel, restore dark mode and open Default Operator. Its existing legacy grant still exposes the review-reason field; Record administrator ownership remains disabled without a reason. No ownership or role change is applied.
- Cancel and return to the SSO Reviewer. Main tab1 remains on the improved dark dialog. Isolated tab4/4180 retains the separate nine-receipt view; the user's chat/GitHub tabs remain open. Future demos identify main versus isolated environment and the reason for switching before doing so.

The presentation child .3e.4a.ui is checked. This is a usability improvement to the accepted evidence/source workflow, not additional provider authority or Phase 4 closure.

## Retained evidence and limitations

Ignored local folder: `tmp/local/patch-posture-demo/authority-review-20261215/`. It contains `storage-test.jsonl`, final `ui-final-tests.json`, `authority-audit-page.csv`, `summary.json`, local launch configuration and isolated build artifacts. Do not commit runtime configuration or database contents. Screenshots were displayed in chat; the previous browser-runtime screenshot-file permission limitation is not presented as an archived image.

The .3e.4a evidence-review child and matching label/resource fixes are checked on these recorded results. Parent .3e.4, actual configured/permitted execution through the app, intended organization-provider authority/revocation qualification, broader LDAP identity/queued-authority work and Phase 4 remain open. The original execution order and deferred host prerequisites remain unchanged. These new source/documentation changes are uncommitted; previous refresh commit `2ee047db` was pushed and remote-verified separately.
