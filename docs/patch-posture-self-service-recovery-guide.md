> **API access-token profile,6 November2026:** browser ID-token fallback removed; explicit API audience/type/client/scope/lifetime checks passed automated tests and main-app SSO verification. Live API access token200, ID token401 and Viewer administration403. Provider-specific/Entra qualification remains open. [Evidence and limits](control-one-organizational-sso-guide-2026-11-05.md#verified-api-access-token-profile---6-november-2026).

9 November scheduler investigation: distinct denial reasons and failure diagnostics passed 156 combined shuffled checks plus 25 final targeted checks; the original failure has not been reproduced or diagnosed. The existing main-app readiness check remains blocked by unknown service health. Parent .3t and Phase 4 remain open. [Evidence and limitations](patch-posture-scheduler-investigation-2026-11-09.md).


<!-- identity-audit-status-20261106 -->
6 November execution-authority follow-up: the optional single-provider current-authority contract, transactional issuer/subject binding and schedule/dispatch/start guards are implemented with bounded isolated tests. The main-app demonstration proved fresh SSO retains a binding while preserving Viewer restrictions and the unconfigured unattended-execution block. **The identity parent and Phase 4 remain open:** the configured/permitted live provider workflow and actual provider qualification are still outstanding. No multi-organization or VM work was reintroduced. [Current evidence and limits](patch-posture-organization-policy-2026-11-03.md#current-provider-execution-authority---6-november-2026).

6 November browser-exchange follow-up: bounded token-request/body handling and safe failure messages are implemented; 42 affected tests, TypeScript, lint and the production UI build passed. Ambiguous callback refusal and fresh normal SSO recovery were demonstrated live. Network-fault injection permission was declined, so that live test remains unchecked alongside actual-provider qualification. Identity/Phase 4 parents remain open. [Evidence and operator guidance](control-one-organizational-sso-guide-2026-11-05.md#bounded-browser-token-exchange---6-november-2026).


<!-- role-writer-status-20261106 -->
6 November role-writer follow-up: P4-08b.3d.6a.3e is verified in the main app (retained deadlines, new-grant actor and atomic before/after audit; temporary Viewer grant cleaned up). [Evidence and walkthrough](patch-posture-organization-policy-2026-11-03.md#administrator-role-writer-qualification---6-november-2026). Parent identity/provisioning requirements and Phase 4 remain open; [canonical checklist](patch-posture-phase-acceptance.md). VM work stays deferred and multi-organization SSO stays withdrawn.


> **Browser SSO provision confirmed, 5 November 2026:** the UI already implements a conditional SSO button, PKCE redirect and callback/token exchange; the backend implements OIDC verification and source reconciliation. Real-provider qualification and discovered callback/session-lifetime gaps remain unchecked. [Inspection](patch-posture-organization-policy-2026-11-03.md#existing-browser-sso-provision-confirmed---5-november-2026).

> **Fresh browser identity-origin demo, 5 November 2026:** a separate pre-creation replay demonstrated both first sign-ins, automatic user creation, Operator → Viewer, fallback identity/no-tenant access, token removal and administrator source review. Tokens ended disabled; permission-page/navigation gaps are tracked open. [Full walkthrough](patch-posture-organization-policy-2026-11-03.md#fresh-browser-account-origin-walkthrough---5-november-2026).

> **Authentication reconciliation, 5 November 2026:** new authority-bound grants remove obsolete authentication roles while preserving independent grants. Isolated tests and a configured-token/live UI demo showed Operator + Viewer → Viewer, 403 after role removal and 401 after token removal. Legacy migration and live OIDC/queued provider authority remain open. [Evidence and limits](patch-posture-organization-policy-2026-11-03.md#authentication-grant-reconciliation---5-november-2026).

> **Grant writer attribution, 5 November 2026:** supported global writes retain administrator/provisioning origins and preserve independent grants; persistence failures deny authentication. Isolated database/auth/server checks, 13 UI tests and an existing Viewer live review/save passed. P4-08b remains open. [Evidence and limitations](patch-posture-organization-policy-2026-11-03.md#global-grant-writer-attribution---5-november-2026).

> **Live source revocation verified, 5 November 2026:** the isolated app revoked the reviewer’s expired administrator-owned viewer grant through explicit review; directory viewer access remained effective after reopening. The retained audit table contains claim_legacy, set_expiry and revoke events. [Evidence and limits](patch-posture-organization-policy-2026-11-03.md#live-administrator-source-revocation---5-november-2026).

> **Post-expiry workflow verified, 5 November 2026:** the isolated app showed the administrator viewer grant Expired and no effective roles before directory sign-in. Normal reviewer sign-in received a separate directory-default viewer grant; user/role administration was Forbidden. The expired administrator grant was retained without renewal. [Evidence and limits](patch-posture-organization-policy-2026-11-03.md#post-expiry-verification---5-november-2026).

> **Administrator source deadline demonstrated, 5 November 2026:** existing reviewed viewer grant was time-limited through the isolated app, reopened successfully, and an audited set_expiry action was retained. Overlapping directory-grant preservation and revocation passed isolated tests. Full P4-08b remains open. [Evidence](patch-posture-organization-policy-2026-11-03.md#administrator-source-changes---5-november-2026).

> **Live legacy-grant review, 5 November 2026:** the isolated app demonstrated an authorized administrator recording ownership of the existing LDAP reviewer’s viewer grant, preserving its role and deadline; one review audit record was retained. Role-source editing and the full P4-08b.3d lifecycle remain open. [Steps and evidence](patch-posture-organization-policy-2026-11-03.md#live-legacy-grant-review---5-november-2026).

> **Source-expiry storage verification, 5 November 2026:** isolated PostgreSQL tests passed for overlapping directory/administrator grants and expiry after directory removal. Source-aware administrator UI, legacy review, queued directory authorization and live app demonstration remain open under P4-08b.3d. [Evidence](patch-posture-organization-policy-2026-11-03.md#source-specific-expiry---5-november-2026).

> **Scheduled directory authority safeguard, 4 November 2026:** source now rejects disabled or LDAP-backed scheduling actors at scheduled dispatch and execution-start until live directory authority is qualified. Isolated database tests passed; the change is not deployed and the live app demonstration is pending. P4-08b.3d remains open. [Evidence](patch-posture-organization-policy-2026-11-03.md#scheduled-directory-authority-safeguard---4-november-2026).

> **Directory-backed organization execution gate, 4 November 2026:** source now blocks organizational patch authorization when its designated owner or approver uses LDAP; isolated database tests exercised dispatch and execution-start. This is a temporary fail-closed limitation, not live-directory authorization, and is not deployed to the existing Local Development backend. P4-08b.3d remains open. [Details](patch-posture-organization-policy-2026-11-03.md#directory-backed-organizational-execution-gate---4-november-2026).

> **LDAP interactive-session recheck demonstrated in an isolated real directory, 4 November 2026:** a per-request fail-closed guard blocked the same session after group removal; a TLS-backed fresh sign-in showed the lower role. The guarded backend is isolated to the demo; global-role provenance, queued execution authority and full P4-08b.3d remain open. Final targeted server/database regressions passed against the disposable test database; broader qualification remains open. [Demo, evidence and limits](patch-posture-organization-policy-2026-11-03.md#ldap-session-recheck-and-isolated-openldap-live-demo---4-november-2026).

> **Bounded LDAP account identity guard, 4 November 2026:** existing-account cross-provider and directory-email mismatch denial passed isolated fixtures and was deployed locally; existing app access and service health were rechecked. P4-08b.3d remains open for immutable directory identity, live-session group revocation, directory/TLS integration and failure qualification. [Evidence and limits](patch-posture-organization-policy-2026-11-03.md#directory-identity-binding-follow-up---4-november-2026).

> **Directory identity binding follow-up in progress, 4 November 2026:** source now rejects an existing account provider/email mismatch before directory role synchronization. Focused tests and deployment are pending; immutable directory identity, session revocation and real-directory/TLS qualification remain open. [Details](patch-posture-organization-policy-2026-11-03.md#directory-identity-binding-follow-up---4-november-2026).

> **Bounded directory sign-in guards verified, 4 November 2026:** disabled-account and role-sync failure checks plus rejection of failed LDAP group searches passed focused server fixtures and a loopback LDAP protocol test. The candidate is deployed locally; existing tenant access and service health were checked in the app. Real directory integration, identity collisions, revocation races and transport trust remain open under P4-08b.3d; overall Phase 4 remains open. [Evidence and limitations](patch-posture-organization-policy-2026-11-03.md#directory-sign-in-review-in-progress---4-november-2026).

> **Directory sign-in review in progress, 4 November 2026:** a source fix for disabled accounts and directory role synchronization is not yet deployed or qualified against a real directory. Group-search fallback, identity, revocation and transport checks remain open under P4-08b.3d. Overall Phase 4 remains open. [Details](patch-posture-organization-policy-2026-11-03.md#directory-sign-in-review-in-progress---4-november-2026).

> **Stale role saves and write-time authority qualified, 4 November 2026:** global-role writes now require the reviewed snapshot and current administrator authority inside the locked transaction. Database/API and eight UI checks, TypeScript, lint and production builds passed. A real two-tab same-role save demonstrated stale rejection, disabled retry and refresh recovery without expanding access. The discovered local-session audit actor gap is fixed and a new attributed receipt verified. P4-08b.3c is checked; broader onboarding and overall Phase 4 stay open. [Procedure, live evidence, client upgrade requirements and limits](patch-posture-organization-policy-2026-11-03.md#revision-bound-global-role-saves---4-november-2026).

> **Concurrent global-role replacement fixed, 4 November 2026:** replacements now lock the account row and commit one complete submitted role set. Isolated lock/cancellation/concurrent-write and shared authorization regressions passed; the built candidate is deployed and the existing app editor was inspected/cancelled without live permission changes. P4-08b.3b is checked. Stale-editor conflicts, atomic write-time authority and broader onboarding remain open; overall Phase 4 stays open. [Evidence, UI steps and limits](patch-posture-organization-policy-2026-11-03.md#global-role-replacement-serialization---4-november-2026).

> **Global/tenant role boundary fixed, 4 November 2026:** global user editors now read only global assignments, require explicit global scope on writes, preserve temporary tenant grants and block unverified-scope edits. Dedicated database/API and seven UI checks, TypeScript, scoped lint and production build passed; the tested backend is deployed and the existing Operator editor/history were demonstrated without changing permissions. P4-08b.3a is checked; broader onboarding and overall Phase 4 remain open. [Evidence, API upgrade requirement and UI steps](patch-posture-organization-policy-2026-11-03.md#global-role-editor-boundary-qualified---4-november-2026).

> **Live delegated authority verified, 4 November 2026:** user-approved existing Operator CISO grants proved natural expiry and explicit revocation in the same normal signed-in session. Revision 5 retains five events; zero active tenant grants remain and global operator access is preserved. P4-08b.2 is checked for this declared case. The access refresh also corrects cached profile-role display; affected tests, TypeScript, lint and production build passed. Overall Phase 4 stays open. [Live steps, exact times, cleanup and limits](patch-posture-organization-policy-2026-11-03.md#live-operator-expiry-and-revocation-qualified---4-november-2026).

> **Tenant access fix verified, 4 November 2026:** the matching backend is deployed with migration 181 clean; the tenant-access 404 is resolved. Dedicated database/API checks, 48 targeted UI tests, TypeScript, lint and production UI build passed. The visible Admin/CISO demo retained grant 1 / revoke 2 for the existing viewer without increasing privileges, verified reviewer navigation/permissions and left zero active tenant assignments. Overall Phase 4 remains open; VM work stays deferred. [Evidence, repeatable UI steps and limits](patch-posture-organization-policy-2026-11-03.md#qualified-tenant-access-and-reviewer-fix---4-november-2026).

# Repeat the post-recovery patch verification

> **Separate-account organization workflow, 3 November 2026:** normal existing Admin/CISO sign-ins demonstrated draft 3, review 4, CISO approval 5 and Admin withdrawal 6. Exact controls are retained; adopted-tenant approval/dispatch/online-start gates reject invalid or changed authority. Automation remains disabled, with no new package job or role-membership grant. [Procedure, test evidence, adoption/platform limits and remaining Phase 4 work](patch-posture-organization-policy-2026-11-03.md#separate-accounts-and-execution-enforcement-follow-up). Earlier record-only checkpoints are historical. Overall Phase 4 and P4-08/P5-08 remain open; VM work stays deferred.

> **Organization sign-off foundation, 3 November 2026:** validated administrator identities, revision-bound draft/review/independent-approval/withdrawal records, retained history and complete export are implemented. The live lab is revision 2 / review; self-approval is blocked and no installation is authorized. This is a governance record foundation, not complete execution-policy integration. [Procedure, tests, live evidence and remaining P4-08i work](patch-posture-organization-policy-2026-11-03.md). P4-08a–i and P5-08 remain open; VM work stays deferred.

> **Organization policy acceptance, 3 November 2026:** the user requires discoverable administrator UI, recorded organizational approval and applicable backend/agent enforcement for production scope, action permissions, maintenance/disruption, remediation priorities, rollout/verification, recovery, trust/access and audit evidence. These broader requirements are explicitly open under [P4-08a through P4-08i and P5-08](patch-posture-phase-acceptance.md#organization-policy-ui-and-enforcement-acceptance). Existing bounded passes remain valid; this documentation update does not implement the missing workflows, approve production activation or resume deferred VM work.

> **Repeat live operator demonstration, 2 November 2026:** demonstrated the real saved package/canary/window scope, unsaved scheduled-mode/UTC examples, failed host readiness and disabled activation. Reopened the earlier real CA-package deployment and matching installed inventory, while showing its no-security-baseline/unknown verification and blocked promotion. Saved policy revision 7 remained unchanged; no new installation or schedule was created. [Repeatable steps and exact evidence limits](patch-posture-phase4-automation-2026-11-02.md#repeatable-operator-demonstration).

> **Scheduled execution engineering, 2 November 2026:** durable exact-plan scheduling, individual canary authority, narrow automatic follower gates, current host readiness, policy withdrawal/stop controls and retained execution receipts are implemented, tested in isolation and deployed locally for readiness verification. The live Docker readiness check reports unknown service health and incomplete service inventory; installation remains disabled. [Procedure, passing conditions, test evidence and current limits](patch-posture-phase4-automation-2026-11-02.md). Earlier draft-only statements below are historical; full-host/production qualification and overall P4-07 remain open.

> **Phase 4 operational controls, 2 November 2026:** stable queue/history pagination, complete retained-review snapshot exports, guarded archive-before-purge retention, explicit in-app notification recipients/deduplication and scoped disabled scheduled/automatic policy drafts are implemented. Dedicated database/API regressions and 53 affected/shared UI tests passed, plus TypeScript, scoped lint and production build. See the [operator procedure, live evidence and limits](patch-posture-phase4-operations-2026-11-02.md). Installation remains recommendation-only; saving a draft does not qualify service/reboot outcomes, activate an executor or complete Phase 5. VM/full-host and external recovery/trust gates remain open.

> **Recommendation-only governance, 2 November 2026:** tenant priority rules, reviewed owners/deadlines, expiring context/exceptions, escalation queue and scoped evidence export are implemented in the existing lab. Forty UI checks and sequential Go/API/storage regressions passed; the live demo created review records and no new patch-installation jobs. Lab policy examples are not a production policy. That initial bounded checkpoint is historical; the operational-controls follow-up above qualifies pagination/export, retention and in-app escalation. Full Phase 4 remains open for complete support/health and active automation acceptance. [Walkthrough and limits](patch-posture-phase4-governance-2026-11-02.md).

> **Exact online plans, 2 November 2026:** bounded direct/proxy Ubuntu APT preparation, acquired exact versions, approval/expiry binding and install-time drift checks are implemented. Security/database/UI tests and an isolated real proxy upgrade passed. A separate live app canary (896236db) then completed the exact ca-certificates upgrade through the deployed authorization hook: APPLIED, PKGS 1, clean audit/TLS and fresh inventory. Verification remains unknown (no security baseline), with promotion blocked. Original lab sources/configuration were preserved; one authorized lab package changed. Full Phase 3/4 and production rollout remain open. [Walkthrough and evidence](patch-posture-exact-online-plans-2026-11-02.md).

> **Phase 4 exact offline review, 30 October 2026:** newly prepared format-3 plans bind exact before/after package versions, requested/dependency scope and a one-hour expiry into the manifest and approval identity. Approval deadlines cannot outlive the plan; expired or changed plans reject before installation. Deployment, Approvals and per-node history share the review, with reboot impact unknown and service review required. Legacy format-2 plans remain explicitly labelled without these new guarantees. Signed native tests and a real network-disabled reinstall passed; the enrolled lab package/configuration baseline stayed unchanged. P4-04b is bounded to the existing Ubuntu offline path; direct/proxy exact planning, tenant urgency/governance/automation, full-host qualification and full Phase 4 remain open. [Walkthrough and evidence](patch-posture-phase3-platforms-2026-10-29.md#phase-4-exact-offline-plan-review---30-october-2026).

> **Phase 4 update explanations, 30 October 2026:** bounded P4-04a now provides server-derived, read-only candidate reviews in node Packages and Recommendations: installed/candidate versions, selected findings addressed, evidence age/expiry, explicit dependency/reboot/health limitations and required operator steps. Expired, unverified or superseded evidence cannot retain a positive review. Live Local Development showed a newer ca-certificates candidate without a supported security-fix claim, and base-passwd requiring more evidence. Go regressions, 14 UI tests, TypeScript, scoped lint and production build passed. Full P4-04/Phase 4 and Phase 3 production/full-host acceptance remain open. [Evidence and repeatable walkthrough](patch-posture-phase3-platforms-2026-10-29.md#phase-4-read-only-update-explanations---30-october-2026).

> **Proxy status evidence correction, 30 October 2026:** the proxy list now derives its visible status from matching host-policy/job/receipt/proof evidence. Legacy saved installing without a managed job is Legacy / unverified; a new binding without an action is Registered / unverified. Pending requests say Awaiting target result, never imply installation has started. Recorded verification is historical, not continuous health. Real isolated Docker/Squid source/destination/TLS/redirect tests passed again. Full-host/systemd/reboot/power-loss and production acceptance remain open.

> **Repository probe follow-up, 30 October 2026:** proxy readiness now requires HTTP 2xx from the exact reviewed HTTPS URL. Redirects are rejected without following them; login/redirect responses cannot certify readiness. Agent regressions, the production probe through real network-isolated Squid, and five management-dialog tests passed. The existing bound container remains registered/unverified with lifecycle actions unavailable because it lacks systemd. P3-07d/full-host and production gates remain open.

> **Managed proxy workflow, 30 October 2026:** the bounded Ubuntu 24.04 amd64/systemd software path now includes immutable host binding, reviewed policy revisions, explicit client CIDRs, HTTPS repository probes, managed install/reconfigure/remove, transactional receipts and timeout/concurrency guards. Agent/API/database tests, real isolated Squid ACL/TLS tests, 32 UI tests, TypeScript, lint, production UI build and Windows cross-compilation passed. The live lab registration is bound at revision 1 but remains registered/unverified with no lifecycle job: the existing container has no systemd. P3-07g is checked for bounded software evidence; P3-07d/full-host and production rollout acceptance remain open. VM deferral is unchanged. Earlier gate-only/foundation walkthroughs are historical; use the Manage workflow documented below.

> **Proxy durability foundation, 30 October 2026:** bounded P3-07f adds durable agent reservations/results, no replay after restart, a shared patch/proxy mutation lock, expiring target-bound request validation, transactional database job creation/deduplication and authenticated receipt read-back before acknowledgment. Agent, server, dedicated PostgreSQL and existing dispatch regressions passed. Heartbeat delivery reads durable jobs behind an explicit capability gate; public lifecycle actions remain blocked and the current agent does not advertise that capability. Proxy health is not inferred from receipts. P3-07d and overall Phase 3 remain open for public endpoint integration, remote-client ACLs, actual lifecycle/upstream and full-host qualification. VM work remains deferred.

> **Proxy lifecycle safety, 30 October 2026:** proxy registration now records registered status and explicitly saves connection details only. Unqualified install/reconfigure/removal and generic lifecycle job creation reject; legacy workers return an error instead of claiming execution success. Live removal rejection preserved the existing proxy. Bounded P3-07e is checked; P3-07/P3-07d remain open for actual durable lifecycle implementation, remote ACLs, concurrency, upstream and host qualification. VM deferral is unchanged.

> **Management overview navigation, 30 October 2026:** select a tenant, open sidebar Patch posture, then click View management overview beside Refresh. Use Open source view on the detail page to return. The link is available in the selected-tenant operational view; phase acceptance and deferred VM gates are unchanged.

> **VM-dependent work deferred by user, 30 October 2026:** full-host isolation, interruption during installation, power-loss/reboot and host recovery qualification are on hold because the local VM is currently unavailable. Existing acceptance boxes remain unchecked; Phase 3 and production sign-off remain open. Work continues on the existing enrolled lab and isolated tests, beginning with assessment consistency under P4-03. No VM preparation or Windows agent/service change is authorized by this deferral. Bounded P4-03a assessment presentation passed in the selected tenant: shared Control Room coverage warning, saved node assessment/verification and truthful unavailable states; full P4-03 remains open.

> **Offline plan identification, 30 October 2026:** available plans now show the successful preparation request ID and its stable completion time, matched to the exact content digest. Re-preparing the same package version updates those details while keeping one latest plan per machine. Older/manual plans explicitly show unavailable preparation details. [Display behavior and validation](patch-posture-phase3-platforms-2026-10-29.md#offline-plan-preparation-identity---30-october-2026). Phase acceptance gates are unchanged.

> **Airgapped recovery checks, 30 October 2026:** preparation expiry/source revalidation, cancellation, durable late-result receipts and polling reconnection have been hardened. Live app request a01e1d6d expired naturally; 79f7c04d failed after its source was disabled; 4044c310 reported interruption after a controlled agent restart without replay. Fresh request 1ae94861 succeeded and published the selectable plan; all 22 journal entries are acknowledged. Bounded P3-03l is checked. Native signed-repository/failure checks, isolated PostgreSQL tests and 50 focused UI tests passed. Full-host power-loss/reboot/service isolation and production rollout gates remain open. [Acceptance and live recovery evidence](patch-posture-phase3-platforms-2026-10-29.md#airgapped-preparation-recovery-qualification---30-october-2026).

> **App-driven offline preparation, 30 October 2026:** repository registration and Prepare offline plan are implemented and deployed to the existing lab. Administrators register the trusted Ubuntu source; operators request exact package versions through the app. Preparation never authorizes installation. The missing-content request failed safely; a fresh app preparation succeeded without installing packages. Its separately approved deployment 1d1fd425 completed APPLIED / PKGS 0, with later unknown verification and blocked promotion. Bounded acceptance P3-03k is checked. Manual staging and JSON import remain available. [Procedure, security contract and live evidence](patch-posture-phase3-platforms-2026-10-29.md#app-driven-offline-preparation---30-october-2026). Full-host/production gates stay open.

> **Agent-published offline plans, 30 October 2026:** the app now defaults to agent-published plan selection; manual JSON import remains available. Staging publishes the latest validated plan through the enrolled agent heartbeat, with a five-minute server receipt lease and approval/dispatch revalidation. App-approved lab requests 140f0755 and final guarded 3c10d82f completed APPLIED / PKGS 0 (same-version reinstalls), with later unknown verification and blocked promotion. This qualifies bounded discovery/selection, not full production readiness. [How entries are created, operator steps, tests and limits](patch-posture-phase3-platforms-2026-10-29.md#agent-published-offline-plans---30-october-2026).

> **Live offline qualification, 30 October 2026:** the existing Ubuntu 24.04 amd64 lab passed app plan import, mandatory approval and a real offline upgrade (74fbbc9f, APPLIED / PKGS 2). A separate corrupted-archive request (0e42a303) failed before installation; after restoring verified bytes, a freshly approved recovery request (17e6eb2f) completed APPLIED / PKGS 0. Later complete inventory retained verification unknown (no security baseline), with promotion blocked. Bounded software workflow P3-03i is checked; P3-03e/parent P3-03 and full-host/production gates remain open. [Current implementation and evidence](patch-posture-phase3-platforms-2026-10-29.md#live-offline-workflow---29-october-2026). Earlier all-offline-blocked checkpoints below are historical.

> **Phase 3 checkpoint, 29 October 2026:** P3-02 runtime/mode availability and pre-approval rejection gates are locally qualified. Live offline request 23b92d9c created no approval/job; separately approved Linux/apt proxy request 45754a16 completed APPLIED / PKGS 0 with promotion correctly blocked. Current agent IP 172.19.0.2 is now distinguished from enrollment/configured IP 172.19.0.3. [Matrix, implementation, live steps and remaining qualification](patch-posture-phase3-platforms-2026-10-29.md). Overall Phase 3, full-host and production gates remain open. Earlier demonstration documentation was committed as 9d400d58; this implementation checkpoint is uncommitted.

> **Fresh live demonstration, 29 October 2026:** New app-approved deployment b4e48dd8 completed APPLIED / PKGS 0; later assessment 4788a20d produced verification unknown (no security baseline), with promotion blocked. Signed repository refresh, isolated security/reconciliation tests and fresh live-database restoration passed. The temporary proxy ACL was repaired for the changed lab IP; original direct/no-proxy settings were restored. [Exact steps, evidence and pending gates](patch-posture-self-service-recovery-guide.md#fresh-live-workflow-demonstration--29-october-2026). Phase acceptance is unchanged; remaining host/platform/production gates stay open.

## Prepare an offline plan from the app - 30 October 2026

This is now the normal operator workflow for the declared Ubuntu 24.04 amd64 profile. The command-line procedure below remains available as an advanced/manual fallback. The software has been exercised on the existing lab; full-host and production rollout qualification remains open.

### Administrator setup and content transfer

1. Enroll the target in the correct tenant using the existing procedure and deploy an approved agent supporting `offline_prepare_version: 1`. Keep its authenticated internal Control One connection available while upstream package access is isolated.
2. Open **Patch posture → Deploy patches… → airgapped → Agent-published plan → Prepare a new offline plan**. Select **Preparation target**. This does not select or authorize an installation.
3. Expand **Administrator: register approved repository**. Enter a clear repository name, independently trusted SHA-256 of the existing Ubuntu archive keyring, matching suite (for example noble-updates) and component (for example main). Enable preparation and save. This API requires administrator access to the target's tenant; ordinary operators cannot register replacement trust configuration.
4. The app shows **Content destination on this machine**, derived from the server-assigned repository UUID: `/var/cache/control-one/offline-sources/<repository-id>/repository`. Transfer the approved vendor-signed repository metadata/indexes plus selected package archives and all dependencies there through the site's controlled transfer process. Root owns/protects the tree. Registration itself does not download anything. Do not paste our lab hash into another environment without verifying its trusted keyring.

### Operator preparation, review and installation

5. In **Exact packages to prepare**, enter exact selections such as `libudev1=255.4-1ubuntu8.18`, separated by spaces, commas or newlines. This is the lab example, not a recommendation for every client. Click **Prepare offline plan**. No terminal staging command or JSON upload is needed for this step.
6. Watch **Preparation: running → succeeded/failed** and its request ID. The app polls the target-scoped result. A missing directory, invalid signature, missing dependency, changed registration, incompatible/stale runtime or expired request must fail; repair the cause and create a fresh request. The old failure remains in job history. Preparation is bounded to the approved source and local signed content, uses the durable journal and does not run an installation command.
7. On success the published-plan list refreshes. The option includes the preparation request ID and completion time; select it to see the full ID. Re-preparing the same content updates these details in the same machine option. Older/manual plans can show Preparation details unavailable until a fresh app preparation records them. If the agent has not sent its next heartbeat yet, click **Refresh plans** after that heartbeat (60 seconds in this lab). Select the machine/package plan. The app selects exactly one installation target and shows exact requested/resolved versions and integrity checks.
8. Review that plan, give a reason and click **Deploy to 1 node**. This creates a separate installation request in **Approvals**. Review the target and exact plan there before approving. **Preparing a plan is never installation approval.**
9. Open the new request's **Per-node** result; use **Refresh result**, **Approved offline content plan** and **Execution log**. Check Status, PKGS and later inventory/verification separately. A same-version reinstall can report APPLIED / PKGS 0, with unknown verification and blocked promotion if no security baseline exists.

### Recover a failed preparation

1. Return to **Patch posture -> Deploy patches... -> airgapped -> Agent-published plan -> Prepare a new offline plan** and select the same preparation target. The latest request and its terminal message load from the server, including after a browser refresh.
2. Read the failure before retrying. A timeout means the ten-minute request expired; verify the agent is connected and inspect staged content. A changed/disabled repository means an administrator must confirm the approved registration. An interrupted preparation means the agent restarted after reserving work; it deliberately does not replay that request. Missing or invalid content requires repairing the signed local repository and dependencies through the controlled transfer process.
3. Keep the failed request ID for the audit record. Do not edit the job, delete the agent journal, bypass signing or reuse its installation approval. A temporary connection error shows automatic retry; a recovered connection clears that polling error without erasing the actual failed result.
4. Once the cause is repaired, enter the intended exact package versions and click **Prepare offline plan** to create a fresh request. Wait for **Preparation: succeeded. Offline plan prepared; no packages installed**. If the next agent heartbeat has not published the plan yet, use **Refresh plans** after it arrives.
5. Select the fresh available plan, review its requested and resolved package versions, target and integrity checks, then submit a separate installation request for approval. Preparing a plan changes no installed packages.

The controlled 30 October lab demonstration followed these steps: natural expiry a01e1d6d, disabled-source rejection 79f7c04d, interrupted reservation 4044c310, and fresh success 1ae94861. All 22 journal records were acknowledged and the package database remained unchanged. Deliberate agent stopping/restarting was lab fault injection, not a routine production operator step. Full-host installation interruption, power-loss and reboot qualification remains open. See the [recovery acceptance evidence](patch-posture-phase3-platforms-2026-10-29.md#airgapped-preparation-recovery-qualification---30-october-2026).

**Fallback:** choose **Manual JSON import** when using a public plan generated on the intended target through the retained `offline-stage` command. Both sources retain mandatory installation approval and all installer checks. An app preparation failure does not erase an older valid published plan, so review exact scope/digest rather than assuming any visible option came from the failed request.

## Create an agent-published plan on a target - 30 October 2026

The plan picker is now the normal app path. The signed package repository must still be prepared/transferred by an administrator; the app does not automatically fetch or build it. The current tested profile is Ubuntu 24.04 amd64. Production rollout remains subject to the open acceptance gates.

1. Enroll the intended target in the correct tenant using the existing enrollment procedure. Use a qualified agent build supporting published plans, and verify its authenticated heartbeat to the site's internal Control One endpoint. Docker is only our lab transport; a real Ubuntu server uses its administrator terminal/SSH session.
2. Through the site's controlled transfer process, place approved vendor-signed repository metadata, indexes, selected `.deb` files and all required dependencies in a protected local directory. Verify the trusted public keyring/pin through an independently trusted process. Match release, architecture and exact versions; do not copy our lab's paths/hashes blindly.
3. As root on the target, run the installed agent's `offline-stage` command, using that host's existing configuration. For illustration only (replace the binary/config/repository paths, trusted hash and package version with verified site values):

```sh
sudo /path/to/installed/controlone-agent offline-stage \
  --config /path/to/existing/nodeagent.yaml \
  --repository /srv/controlone/approved-apt \
  --keyring /usr/share/keyrings/ubuntu-archive-keyring.gpg \
  --keyring-sha256 TRUSTED_KEYRING_SHA256 \
  --suite noble-updates --component main \
  --packages PACKAGE_NAME=APPROVED_EXACT_VERSION
```

Do not paste the placeholders unchanged. Successful staging publishes the latest local plan pointer and also prints public JSON. It does not install packages. For manual transfer, redirect successful output to a JSON file and retain it securely; do not substitute the agent configuration file.

4. Wait for the target's next heartbeat (60 seconds in this lab), then open the correct tenant → Patch posture → Deploy patches… → airgapped. Leave Plan source **Agent-published plan**. Click **Refresh plans** and select the machine/package option. It automatically selects one target and displays the requested/resolved exact versions. An absent plan means discovery is not ready: inspect staging success, agent capability/connectivity and freshness; do not enter a fabricated option.
5. Review the exact dependency list, machine identity and integrity checks. Submit, then review/approve in Approvals. A fresh heartbeat renews discovery freshness without changing the approved content identity. A different plan or source requires new review.
6. Open the new deployment's Per-node result. Inspect Status, PKGS, retained Approved offline content plan, execution log and later inventory/verification. APPLIED / PKGS 0 means a same-version operation can have succeeded; it is not a proven vulnerability fix. The observed 140f0755 request completed through this flow without a file upload.
7. For controlled transfer/troubleshooting, choose Plan source **Manual JSON import** and load the public file generated on the intended target. Mandatory approval and all installer checks remain. After a baseline change, content change, expiry or withdrawal, restage and submit a fresh request; do not edit old history.

## Repeat the approved offline workflow - 30 October 2026

Use this workflow for the qualified **Ubuntu 24.04 amd64 / apt** lab profile. It does not enable offline installation on Windows, dnf/yum or an older agent. The target must have no active default/public route and an independently isolated network which still permits its authenticated Control One connection. A route check alone cannot prevent a permitted local host acting as an upstream relay.

1. **Verify the target.** In Local Development, open Servers → phase0-ubuntu-lab. Confirm its full ID `d033fa85-5796-48ae-8e8a-f82706387326`, advancing heartbeat and current package inventory. Record the installed version. The observed final agent is `phase3-offline-apt-route-20261029`; the runtime must report `offline_apt_version: 1`. This avoids approving for the wrong host or an incompatible installer.
2. **Prepare signed content outside the browser.** An administrator supplies the vendor-signed Release/index plus all selected archives and dependencies on the isolated target. Pin the trusted public keyring hash through a trusted channel. Do not disable signature checks or copy private enrollment files into the repository. The browser imports a public plan, not the repository itself.
3. **Stage using the existing agent binary as root.** For this existing Docker lab, run the command below in Windows PowerShell. It uses the already prepared repository; it does not download newer content or install packages. The hash is this lab's recorded keyring hash, not a universal future value.

```powershell
$dockerExe = Join-Path $env:LOCALAPPDATA 'Programs\DockerDesktop\resources\bin\docker.exe'
& $dockerExe exec controlone-phase0-enrolled-lab-20261020 /usr/local/bin/controlone-agent.candidate offline-stage `
  --config /etc/control-one/nodeagent.yaml `
  --repository /tmp/controlone-offline-install-fixture/repository `
  --keyring-sha256 80a36b0a6de2f69f49d2df75ef473ccde121e9e190b9ea01d20a4f63778d5c31 `
  --suite noble-updates --component main --packages libudev1=255.4-1ubuntu8.18 |
  Set-Content -Encoding utf8 tmp/local/patch-posture-demo/phase3-offline-20261029/operator-offline-plan.json
if ($LASTEXITCODE -ne 0) { throw 'Offline staging failed; do not submit the output.' }
```

The staged snapshot lives under root-protected `/var/cache/control-one/offline-patches/<manifest digest>`. Public archives are readable by APT's sandbox user; private agent state permissions are preserved. The plan binds the installed package database, trusted keyring, exact requested/resolved versions and every staged file. Signed metadata can expire: prepare fresh vendor-signed content when required; do not turn expiry verification off.

4. **Review in the app.** Open Patch posture → Deploy patches… → Mode **airgapped**. Select **only phase0-ubuntu-lab**, give a clear reason, and choose the generated JSON under **Offline content-plan file**. Read the requested version and the entire resolved dependency list. Inventory refresh is mandatory. The earlier real upgrade selected libudev1 and resolved libsystemd0 too; the later same-version recovery resolved only libudev1. Dependency plans depend on the current baseline.
5. **Submit, then approve the exact plan.** Click Deploy to 1 node. In Approvals, inspect the node, exact versions and content/machine integrity checks before Approve. An offline request always requires approval. A changed baseline/content/runtime or expired evidence must be restaged and reviewed; approval is not permission to install arbitrary later content.
6. **Watch the execution.** Open Deployments → the new request's **Per-node**. Identify it using time, package scope and deployment ID. Click **Refresh result** as needed. Expand **Approved offline content plan** to compare the retained versions, and **Execution log** to inspect local file acquisition. The server does not create a runnable offline job before approval.
7. **Read three separate results.** **Status** says whether execution applied or failed. **PKGS** is the number whose installed version actually changed, not the number requested or reinstalled. **Verification / Promotion** says whether later evidence supports remediation and onward rollout. APPLIED / PKGS 0 can be a successful reinstall; APPLIED alone does not prove a finding was fixed. Check fresh inventory, dpkg health, assessment coverage and any reboot/service requirements.
8. **Handle rejection without replaying history.** On 30 October, request 0e42a303 rejected a deliberately corrupted archive before installation and retained its failed result. After the administrator restored the verified original archive and restaged, a *new* request 17e6eb2f received its own approval and completed APPLIED / PKGS 0. Do not change a failed row to applied, clear the journal or reuse its old job. Do not reproduce intentional corruption on a client/production machine.

For the real upgrade, inspect **29 October 16:42:23 / 74fbbc9f**, which changed libsystemd0 and libudev1 from `255.4-1ubuntu8.17` to `255.4-1ubuntu8.18` and reported **PKGS 2**. For the integrity failure, inspect **30 October 07:13:04 / 0e42a303**. For restored recovery, inspect **30 October 07:21:00 / 17e6eb2f**. Times are Africa/Lagos. Later recovery inventory contained 109 packages; verification correctly remained unknown (no security baseline), with promotion blocked. Full-host reboot/power-loss and finding-backed remediation remain separate acceptance gates.

## Fresh live workflow demonstration — 29 October 2026

This was a **new app-created and app-approved request**, not a replay of a previous screenshot. It exercised the implemented Phase 0/1/2 workflow on the existing Local Development Ubuntu lab. It did not claim completion of the remaining host/platform/production phases. Commit under test: `ba4a6fc0`; no product source or new PowerShell script was changed for this run.

### Follow these steps in the app

1. Select **Local Development → Servers → phase0-ubuntu-lab** (`d033fa85-5796-48ae-8e8a-f82706387326`). Confirm CONNECTED / HEARTBEAT CURRENT and agent `phase2-full-qualified-20261028`. In **Packages**, inspect assessment age, native completeness, overall feed coverage, host health and candidate freshness. At the start, yesterday's candidate observations had expired: repository availability correctly showed unknown, even though heartbeat health was current. A Refresh button does not itself collect a new inventory.
2. Perform the existing guide's repository preflight before execution. Today's first refresh found the temporary proxy stopped/not ready, then a restrictive ACL still referring to the lab's old private address. Docker inspection showed the actual lab source had changed from `172.19.0.3` to `172.19.0.2`. The existing `/etc/squid/controlone-demo.conf` was backed up; only its single-host source ACL was corrected. Ubuntu-only destinations, HTTPS port restrictions and signature verification stayed in place. Configuration parsing and the subsequent strict signed apt refresh passed. Recheck the actual source address after future container recreation; do not open the proxy to all clients to get past an error.
3. Simulate **only `liblzma5`**. Apt reported installed/candidate `5.6.1+really5.4.5-1ubuntu0.4`, already newest, with zero upgrades/installations/removals. This is the expected outcome for this package today; no downgrade was used to manufacture a vulnerability or upgrade.
4. In **Patch posture → Deployments → Per-node → Config**, select **proxy**, select **phase0-repo-proxy:3128**, then **Save patch settings**. Close and reopen to verify persisted settings. The initial lab setting was direct/no proxy; restore it after the run. This disposable lab needs its existing proxy for repository access.
5. Click **Deploy patches…**. Leave mode **auto (per-node config)**, enter reason `Fresh full phase demo - 29 October 2026 - liblzma5 only - current-version verification`, enter allowlist `liblzma5`, keep **Refresh package inventory after patching** checked, and select **only phase0-ubuntu-lab**. Confirm **Deploy to 1 node** before submitting. Empty allowlist would mean all eligible packages; dependencies may also change.
6. In **Approvals**, review the fresh request's node, mode, expiry and package scope before approving. Today's deployment was `b4e48dd8-dd65-46bd-83fb-908d8d2a17eb`, created **09:53:08 Africa/Lagos**, proxy mode, `liblzma5`, expiry 30 October 09:53:08. Approved once through the normal app queue. No database approval bypass was used.
7. In **Deployments → Per-node**, watch execution and verification separately. Job `7c7d7ec9-49ef-46d6-a7f9-57511c098c53` ran the real scoped apt command, reported **APPLIED / PKGS 0** at **09:55:03**, then initially **verification pending / promotion blocked**. PKGS 0 is correct: the requested package was already current. No real vendor package upgrade or new security remediation is claimed for this run.
8. Return to **Servers → phase0-ubuntu-lab → Packages**. The later authoritative dpkg snapshot was collected at **09:56:03**; assessment `4788a20d-211f-4803-9edd-214de4b67f86` was saved at **09:56:05**. It showed 109 inputs, complete native dpkg inventory, zero known matches and partial overall product coverage. Expand **Execution verification records**: the new request becomes **verification unknown / no security baseline / promotion blocked**. There was no captured affected finding to prove this no-change execution fixed. Services also remain unknown in this minimal container; a generic health score of 100 is not a patch-service-health certificate.
9. Filter `liblzma5`; expand **Candidate versions and provenance → Repository provenance**. Today's refreshed observations produced 82 repository-verified packages. For liblzma5 the installed version equals the repository candidate and already meets the selected USN-8945-1 boundary. Ubuntu noble-updates/main provenance includes fresh observation time, signed Release digest `75a6128f3574181582bebb2ecfd3a4ee61efd105fa057d379c5ab3ce571be46b`, index digest `6178eea98a941888639f49ccc9a88f6088d5efbed70b605bc3701fa894d611d3` and the repository-recorded expected artifact digest `5bcf5da2339331e21d3f42a831e82c61c54c6b2f29804010e8d59abd0ae52167`. These are selected-advisory and repository proofs, not comprehensive vulnerability coverage.
10. On **Offline agent bundle**, click **Reload tokens** and signed-content **Refresh**. Expired/revoked enrollment entries remain disabled; no eligible token is selected and Download stays disabled. The signed-content table shows active sequence-2 Ubuntu/7-Zip feeds alongside superseded/expired sequence-1 records. No new token, enrollment, content import or feed activation was needed for this demonstration. Open the node assessment's feed details to inspect expiry/provenance.
11. After the request is terminal, restore **Config → direct → No proxy selected → Save patch settings**; close/reopen to confirm. Confirm no queued/running lab jobs, then stop the existing temporary proxy. Preserve the current journal and all old failures. Today's agent configuration hash stayed `FB9C597D247B27728656691107DC33218F5E0F0119D0CA00E839F69A84D87030`. Journal advanced legitimately to `848D258B0FED94D747F2182BAF6FA00A9EDA4C75D421659BBF3532932828AFEB` for the new execution; it was not reset. `dpkg --audit` remained empty and pinned TLS `/healthz` returned `ok`.

### Fresh isolated checks and recovery evidence

The visible app workflow was paired with fresh tests against the new disposable database `controlone_patch_security_test_demo_20261029`. Faults and fixture findings were not injected into the live tenant. Five affected Go packages passed assessment, candidate, dispatch/completion, reconciliation, failure/concurrency and content-lock regressions. Policy-trust fetch/cache tests passed valid signed content and rejected missing/malformed trust, unsigned, tampered, wrong-key and malformed-signature fixtures.

The native lab oracle freshly verified Ubuntu signed repository metadata. It also installed and removed a README-only test package in a temporary isolated dpkg root, with no services or maintainer scripts and no change to the system package database. The real before/empty-after snapshots passed the dedicated PostgreSQL removed-finding test. Journal duplicate/lost acknowledgment, interrupted-execution and corruption/write-failure fixture checks passed; the live request itself was not killed or deliberately corrupted. No new live mid-install/power-loss drill is claimed.

A fresh **live database dump** was restored into `controlone_patch_security_test_live_restore_20261029`. Today's deployment, job, APPLIED/PKGS 0 outcome, verification state, linked later assessment and full verification evidence matched the live record exactly. The live job had **one completion marker, one receipt and one verification event**. Backup SHA-256: `DB6F0CED46C55EE9D2073258C14C72ED553D84EEF99963A1E569F0908D6B223C`. This was a local database restoration, not off-machine protection, coordinated application recovery, managed trust or physical-disk durability acceptance.

Private evidence is in `tmp/local/patch-posture-demo/fresh-full-demo-20261029/`: repository failure/repair/preflight files, `fresh-isolated-contract-tests.txt`, `fresh-native-evidence-tests.txt`, `fresh-native-removal-database.txt`, `fresh-policy-signature-tests.txt`, `exactly-once-effects.json`, `live-final-request.json`, `restored-live-request.json`, `live-backup.dump` and screenshots `applied-verification-pending.png`, `new-verification-outcome.png`, `current-repository-evidence.png`, `signed-feed-status.png`, `final-live-deployment.png`. Keep these runtime/private artifacts out of source commits.

### What this does and does not demonstrate

| Phase | Fresh evidence today | Still pending |
| --- | --- | --- |
| 0 | Actual enrolled-lab baseline, signed metadata, pinned TLS, partial coverage, fresh local DB backup/restore | External recovery, managed production trust, full-host collectors/reboot, maintained broader coverage and baseline reconciliation |
| 1 | New reviewed app approval and real bounded execution, single completion effects, fixture failure/concurrency/journal checks | Full-host power loss and remaining OS/mode qualification; prior real mid-install evidence remains historical |
| 2 | Candidate expiry then refresh, later complete native assessment, pending→unknown verification, honest blocked promotion, isolated positive/negative reconciliation tests | Full-host positive reboot/service/kernel qualification remains in the platform gates; this no-change live request is not a newly verified security fix |
| 3–5 | Existing visible operator controls inspected; no new acceptance claimed | Remaining platform paths, governance/automation, fleet scale, canary/production rollout qualification |

An additional baseline discrepancy remains visible: the node page still displays the earlier observed/enrollment IP `172.19.0.3`, while Docker reports the current lab transport address `172.19.0.2`. The proxy was corrected using actual network inspection; the app's historical IP was not edited manually to hide the discrepancy. Track address-freshness reconciliation under the still-open P0-10 baseline gate. No additional phase checkbox was closed by this demonstration.

> **Current Phase 2 qualification, 28 October 2026:** P2-01 through P2-10 software-contract checks are qualified using the existing Ubuntu lab and isolated tests. [Implementation, test evidence, live demonstration and scope limits](patch-posture-phase2-state-2026-10-27.md#complete-state-contract-qualification--28-october-2026). Full-host reboot/platform, external recovery, managed production trust and production rollout gates remain open in their respective phases. Earlier checkpoints below are historical; use the [canonical acceptance checklist](patch-posture-phase-acceptance.md) for current status.

See [the offline bundle token and dropdown guide](#offline-bundle-token-eligibility-and-dropdown-sources--28-october-2026) for the 28 October picker/download fix and its verification limits.

> **Current phase acceptance, 27 October 2026:** [The six-phase checklist](patch-posture-phase-acceptance.md) records P1-09/P1-10 as passed within the [real mid-install and storage-fault scope](patch-posture-phase1-nonvm-2026-10-27.md). The non-VM Phase 1 work is complete; overall Phase 1 remains open for P1-11/P1-12 full-host/storage and support-matrix qualification. [Phase 2 engineering has started](patch-posture-phase2-state-2026-10-27.md). Phase 0 and the remaining production gates stay open. Earlier dated unchecked rows below are historical checkpoints, not competing current closure claims.

Use the existing **Local Development** tenant and **phase0-ubuntu-lab**, node `d033fa85-5796-48ae-8e8a-f82706387326`. This guide creates a fresh reviewed request after inspecting an interrupted outcome. It does not require a new PowerShell script or re-enrollment.

## 1. Verify the machine

Open Servers > phase0-ubuntu-lab. Confirm the tenant, full node ID, CONNECTED / HEARTBEAT CURRENT and advancing Last seen after Refresh. Open Packages and filter `zlib1g`.

The recorded upgraded version was `1:1.3.dfsg-3.1ubuntu2.3`; this is historical evidence, not a claim about today's newest candidate.

In Windows PowerShell, independently check the existing lab:

```powershell
$dockerExe = Join-Path $env:LOCALAPPDATA 'Programs\DockerDesktop\resources\bin\docker.exe'
& $dockerExe exec controlone-phase0-enrolled-lab-20261020 dpkg-query -W zlib1g
& $dockerExe exec controlone-phase0-enrolled-lab-20261020 dpkg --audit
```

The version should agree with fresh app inventory. `dpkg --audit` should succeed without output. Investigate errors before requesting more work. An interrupted completion can be unknown even after a package installed; retain the failed request and execution journal rather than changing its status or deleting history.

## 2. Prepare the lab repository connection

Cleanup stopped the existing repository proxy. Start it and refresh metadata with strict error handling:

```powershell
& $dockerExe start controlone-phase0-repo-proxy-20261020
& $dockerExe exec controlone-phase0-enrolled-lab-20261020 apt-get -o Acquire::https::Proxy=http://phase0-repo-proxy:3128 -o Acquire::Retries=0 -o Acquire::https::Timeout=20 -o APT::Update::Error-Mode=any update -qq
& $dockerExe exec controlone-phase0-enrolled-lab-20261020 apt-cache policy zlib1g
& $dockerExe exec controlone-phase0-enrolled-lab-20261020 apt-get --simulate install --only-upgrade zlib1g
```

Require a successful refresh without failed-index warnings. Review Installed, Candidate and simulated dependency changes. Equal versions should need zero upgrades; a newer candidate can cause another real upgrade. Resolve connectivity/signature errors without bypassing verification.

In Patch posture > an existing lab deployment > Per-node > Config, choose **proxy**, select **phase0-repo-proxy:3128**, then **Save patch settings**. Close/reopen Config to verify. Mode selection alone changes only the draft.

## 3. Submit a fresh scoped request

Open Patch posture > Deploy patches. Set:

| Field | Value |
| --- | --- |
| Mode | auto (per-node config) |
| Reason | Post-recovery verification - zlib1g only - your date/time |
| Package allowlist | zlib1g |
| Refresh package inventory after patching | Checked |
| Selected machine | Only phase0-ubuntu-lab |

Confirm **Deploy to 1 node**, then submit. An empty allowlist means all eligible packages; keep this demonstration explicitly scoped. Dependencies may also change.

## 4. Review and approve

Open Approvals. Identify your new request by time/deployment ID and check the node, mode and **Package scope**. For this example, scope should show `zlib1g`. **All eligible packages** means the allowlist is empty, not a single-package request. **Package scope unavailable** means the evidence could not be displayed; inspect the deployment before proceeding. Review any exclusions and dependency warning.

Click Approve once after confirming the intended scope. If approval fails, inspect that request's error rather than creating duplicates or bypassing approval. The server independently verifies the approval-bound policy before dispatch; visible package names do not replace that check.

## 5. Verify the result

Open Deployments > your request > Per-node. Allow several minutes for execution and heartbeat reporting. Check:

| Field | Meaning |
| --- | --- |
| STATUS | APPLIED means successful normal completion |
| PKGS | Number actually upgraded; zero is valid when already current |
| ERROR / LOG TAIL | Inspect any failure or available output |

Our fresh request `f3fb9aca-8698-42b7-9275-b9ec32d2ce18` completed with **APPLIED / PKGS 0**: the interrupted first request had already installed the new zlib version. This verified normal recovery without claiming another upgrade. The old interrupted requests remained failed/unknown.

Return to the node's Packages tab, filter zlib1g and compare with `dpkg-query` again. Verify current heartbeat and healthy `dpkg --audit`. Inventory Refresh reloads reported inventory; it does not itself prove a new scan has finished.

If pending/in progress persists, check heartbeat, approval, repository connectivity and active package operations before creating another request. If failed, inspect ERROR / LOG TAIL and host health before deciding on a fresh reviewed request.

## 6. Finish

Once terminal and no package operation needs the proxy, restore Config to **direct / No proxy selected**, then Save. Preserve any existing maintenance-window association; the recorded lab value was empty. Stop the temporary proxy:

```powershell
& $dockerExe stop controlone-phase0-repo-proxy-20261020
```

Record deployment/node IDs, before/after versions, package count and time. Preserve the latest execution journal; restoring an old journal can discard reservations and allow duplicate execution.

The prior interruption drill used a temporary post-install pause and SIGKILL/start only in the disposable container after dpkg completed. It is not part of this normal workflow. Do not downgrade packages or kill a client host to reproduce it. Full-host/power-loss/platform checks and the app's expired vulnerability-feed issue remain separate gates. See [Phase 1 evidence](patch-posture-phase1-execution-2026-10-27.md).
## Live approval package-scope demonstration — 27 October 2026

Browser control became available, superseding the earlier browser-settings blocker for this checkpoint. Visibly submitted a new Local Development request with only phase0-ubuntu-lab selected, explicit zlib1g allowlist and inventory refresh enabled. The app opened Approvals and showed deployment fd65e7d2, node d033fa85, direct mode, Package scope zlib1g and the required-dependencies warning. Requested 27 October 2026 20:17:33 Africa/Lagos; expires 28 October 2026 20:17:33.

The request was deliberately left pending/unapproved for the operator to inspect. No package execution or completion is claimed for this display demonstration; do not approve it solely to clear the queue. Its direct mode reflects the restored node configuration; any later execution needs the repository/preflight checks in the self-service guide. Screenshot: tmp/local/patch-posture-demo/phase1-20261027/approval-package-scope-live.png. The app remains open on Approvals. This closes the visible package-name walkthrough only; other Phase 0/1 gates are unchanged.
## Deployment and per-node package scope — 27 October 2026

Deployments now includes Package scope from the recorded deployment summary. Per-node details repeats Requested package scope above the actual outcome table and explains that PKGS counts actual upgrades and can legitimately be zero. Explicit empty/null allowlists mean All eligible packages; absent or malformed allowlist/denylist evidence displays Package scope unavailable rather than inferring a clean or broad result. Exclusions and the dependency-change warning are retained. The displayed scope is the requested selection, not a claim that every named package upgraded or a list of resolved vulnerabilities.

Visibly demonstrated the existing lab requests in the built-in browser: the list shows zlib1g, liblzma5 and earlier scoped packages; completed recovery request f3fb9aca shows requested zlib1g beside APPLIED / PKGS 0. The existing fd65e7d2 display-demo request remains pending/unapproved. No additional patch request, package execution, node configuration change or backend rollout was needed. Evidence: tmp/local/patch-posture-demo/phase1-20261027/deployment-package-scope-live.png and per-node-package-scope-live.png. Proxies and maintenance Windows remain connection/schedule views, not package execution records. Validation results follow below; Phase 0/1 host/platform/operational gates remain unchanged.

Final deployment-scope validation: all 27 patch UI tests pass, focused ESLint passes, TypeScript and the Vite production build pass (2,794 modules; patch chunk 46.18 kB / 11.45 kB gzip). The initial build caught test-only typing errors (Testing Library role options and fixture narrowing); these were corrected and the full focused validation rerun passed. Evidence: deployment-scope-tests-final.txt, deployment-scope-lint-final.txt and deployment-scope-build-final.txt under tmp/local/patch-posture-demo/phase1-20261027/. Refreshed the app after the successful build and visibly verified requested zlib1g beside APPLIED / PKGS 0; final screenshot retained. The app remains open on that detail view. No new package execution, .ps1 file, backend restart, commit or push was made.
## Non-VM Phase 1 completed; Phase 2 started — 27 October 2026

P1-09/P1-10 passed within their recorded scope: actual libbrotli1 half-installed interruption, honest failed/unknown result without automatic rerun, explicit operator package repair, fresh app-approved APPLIED / PKGS 0 verification and current inventory; plus shared persistence-failure regressions, Unix directory sync, native Windows journal tests, and bounded real Linux disk-full/read-only tests. The new signed agent is installed on the same Ubuntu enrollment, original config is unchanged, temporary proxy/config/observer are restored/removed, and the latest private recovery image preserves all eight acknowledged journal entries. No .ps1 or Windows service replacement, commit or push was made.

See [the detailed non-VM evidence and exact limits](patch-posture-phase1-nonvm-2026-10-27.md). Overall Phase 1 is still open for P1-11/P1-12; do not mark full-host power loss or the full OS/mode matrix passed. [Phase 2 work](patch-posture-phase2-state-2026-10-27.md) has begun with reproduced unsafe version-comparison fallbacks and conservative corrections; its full native-version, persisted provenance, reconciliation and verified-remediation contract remains open. No automatic rollout policy was enabled.

## Restart and Phase 2 checkpoint — 28 October 2026

The host restarted during Phase 2 qualification. The existing launcher now preserves the optional candidate Compose override and waits for candidate API readiness before refreshing the lab TLS upstream. No new PowerShell script was created. The launcher was exercised successfully; UI and API returned HTTP 200 and the enrolled lab reached `/healthz` with its pinned CA. This does not configure automatic Windows startup.

The qualified Phase 2 binary is deployed locally: `tmp/local/patch-posture-demo/phase2-20261028/controlplane-version-qualified`, SHA-256 `3364FFA9C2237C05CDF59FE5844101A8A7C4B896663B5EF0095DE45091F80CA1`. The offline-bundle suite and targeted server vulnerability, bundle, fixed-boundary and approval-scope regressions passed after restart. An obsolete unsigned-feed test fixture initially failed; it now imports an ephemeral-key signed bundle through the real verifier. Production signature enforcement was preserved. Evidence: `offlinebundle-after-restart.txt` and `server-regressions-final.txt` in that directory.

Live app verification selected **Local Development → Servers → phase0-ubuntu-lab → Packages**, filtered `libbrotli1`, and showed `1.1.0-2ubuntu0.1` with a current heartbeat. Configuration and eight-entry acknowledged journal hashes were unchanged; `dpkg --audit` was empty and the temporary interruption hook remained absent. No package installation was repeated. Screenshot: `tmp/local/patch-posture-demo/phase2-20261028/inventory-after-restart-live.png`.

Phase 1 non-VM acceptance remains complete (P1-09/P1-10); overall Phase 1 remains open for P1-11/P1-12. This unplanned restart is continuity evidence, not a controlled physical power-loss test. Phase 2 has a qualified first comparison-safety fix; full native ecosystem ordering, persisted assessment provenance, reconciliation and verified remediation remain open. An expired feed must not be presented as a clean assessment.

The local launcher `scripts/local.ps1` is currently ignored by Git. Its restart fix exists and was tested locally, but must be explicitly included if a later authorized change is packaged for review; no staging, commit or push was performed here. Candidate binaries, enrolled images, credentials and private evidence must not be published.

## Phase 2 assessment checkpoint — 28 October 2026

P2-04 saved assessment evidence and P2-05 the declared Debian/RPM/SemVer comparison matrix are qualified in the local scope. The live app preserves expired assessment evidence across application restart; native differential tests passed 800 comparisons. P2-06 through P2-10 remain open. See [implementation, limitations and evidence](patch-posture-phase2-state-2026-10-27.md#assessment-persistence-and-native-comparisons--28-october-2026) and [the authoritative checklist](patch-posture-phase-acceptance.md).

## Current reconciliation checkpoint — 28 October 2026

Selected signed feeds are now refreshed to sequence 2; the live lab assessment is **partial**, superseding its earlier expired attempt. Atomic finding/assessment updates, stale-input rejection and failure/concurrency tests passed locally. P2-06 through P2-10 remain open; no overall Phase 2 completion is claimed. See [the latest implementation evidence](patch-posture-phase2-state-2026-10-27.md#atomic-reconciliation-and-refreshed-feed-checkpoint--28-october-2026).

Final live attempt after the coverage-count correction: `44409478-9ff2-4525-a813-685d305d7fc0` at 09:27:59 Africa/Lagos, **partial**, 109 inputs, 106 distinct products outside the selected feed mappings and two validated feeds. The three mapped package inputs do not establish complete advisory coverage for those products. Configuration/journal hashes stayed unchanged and package audit passed. Final screenshot: `tmp/local/patch-posture-demo/phase2-20261028/assessment-final-qualified-live.png`; qualification summary is adjacent.

## Offline bundle token eligibility and dropdown sources — 28 October 2026

The Offline agent bundle picker now labels and disables expired, revoked, fully used or invalid-metadata tokens. It selects only an eligible entry, updates eligibility as tokens expire while the page is open, and rechecks expiry on submission. No raw value means Download remains disabled. Tenant changes and failed reloads clear stale token selections. Historical records are retained. The list loads the latest 50 records; an empty eligible list is not proof that every older record is unusable.

### Where the options come from

| Control or entry | Source |
| --- | --- |
| Enrollment token | Stored token metadata for the selected tenant, loaded by listEnrollmentTokens; each record becomes an option using its name and unique ID |
| command-install-linux/windows plus timestamp | Enroll command-install token generation names a new record using the selected OS and Date.now(); this flow requests a 24-hour lifetime and one-node limit |
| re-enroll plus machine name | Repair / re-enroll token generation creates a new named record with a 24-hour lifetime and one-node limit |
| Other descriptive token names | The name provided when that token was created through the UI/API |
| Operating system | Fixed OS_OPTIONS in ui/src/pages/OfflineBundle.tsx: Linux, macOS and Windows |
| Architecture | Fixed ARCH_OPTIONS in the same page: amd64/x86_64 and arm64/aarch64 |
| Tenant selector | Tenant records loaded by TenantProvider; selection scopes the token list |

Opening a dropdown or clicking Reload tokens does not generate a credential. Repeated generation creates separate records, even if names look similar. The token-list API returns metadata rather than recoverable secrets; the raw credential is returned only when generated.

### Repeat the download yourself

1. Select the intended tenant. Open Enroll and select the target operating system.
2. Generate a token only when onboarding is intended. Keep its raw value private; record its expiry and node limit.
3. Open Offline bundle and click Reload tokens. Select the matching usable entry.
4. Paste its corresponding raw value if the picker has no secret. If using a different fresh raw token, clear an obsolete selection first.
5. Select the target machine's OS and architecture; these are not automatic detection of the browser's machine.
6. Click Download bundle. The page sends the signed-in user's authorization as well as the enrollment credential, saves the returned bundle and displays server errors rather than a premature success message.
7. Transfer/install only on the intended authorized target, using the existing bundled installer and signature checks.

Bundle downloads retain normal user authentication. The backend now rejects a token at or above its node limit (zero remains unlimited), as well as expired/revoked credentials. A rejected enrollment credential does not by itself log a valid user out. Installer scripts and existing enrollment were not changed.

### Verification and scope

- [x] Fifteen focused UI/API tests passed, covering eligibility, unlimited limits, expiry timer/submission races, download authorization, errors and session preservation.
- [x] Targeted backend bundle tests passed, including capacity boundaries and rejection without user authentication.
- [x] TypeScript, focused lint and production build passed. Lint reports the existing legacy-configuration deprecation warning.
- [x] Existing launcher deployed the qualified controlplane candidate. SHA-256: 1761B04CD5F3D3C076614756671FDF091AC361C3B0A42B3D3C89FDFEA38AE86F.
- [x] Earlier live app inspection showed expired/revoked options disabled, no expired auto-selection and guidance for obtaining a fresh token.
- [x] Final visible browser check passed on 28 October after browser access recovered: opened the token picker, confirmed expired/revoked entries disabled, reloaded metadata and confirmed Download bundle disabled with an empty raw token field. Evidence: token-picker-final-live.png.
- [ ] A fresh-credential successful download has not been demonstrated live during this fix; successful and rejected downloads are covered by isolated tests.

No new token, package upgrade, Windows service replacement, PS1, commit or push was created for this fix. Initial test-fixture failures were corrected by authenticating the protected route and correcting test types; production authentication was not weakened. Private evidence is under tmp/local/patch-posture-demo/token-picker-20261028/, including the qualified test/build logs and the earlier token-picker-fixed-live.png screenshot. This checkpoint does not close Phase 0, Phase 1 or the remaining Phase 2 acceptance gates.


## Repeat the Phase 2 reconciliation evidence demonstration

1. Select Local Development and open Servers. Expand its group and select phase0-ubuntu-lab, node d033fa85-5796-48ae-8e8a-f82706387326.
2. Confirm CONNECTED / HEARTBEAT CURRENT, then select Packages.
3. Read Assessment evidence before interpreting any zero count. The recorded example is partial, with completeness unknown; 0 known matches is not a clean-host certificate.
4. Expand Evidence and limitations. Compare the saved attempt time/ID, inventory generation, feed generation, exclusions and feed expiry. Read the warning about absent packages and unknown co-installed versions.
5. Filter Installed packages for liblzma5. The bounded demonstration shows 5.6.1+really5.4.5-1ubuntu0.4; compare it with the advisory's applicable fixed boundary using the supported package version semantics, not ordinary text ordering.
6. Keep these views separate: an installed version, a historical finding and execution success are different evidence. This demonstration reads the saved assessment; Refresh inventory reads the latest stored inventory and does not prove a fresh scan or host removal.
7. If a package is missing or an unknown peer exists, retain the finding and investigate inventory completeness/version provenance. Do not manually mark it fixed to make the dashboard green. A trusted complete removal contract and post-install verification are still pending acceptance items.

The adversarial signed-feed and rollback cases were run in isolated fixtures and the dedicated disposable test database. They were not seeded into the live tenant or simulated by uninstalling a package from this enrolled lab. Screenshot: tmp/local/patch-posture-demo/phase2-reconciliation-20261028/reconciliation-limits-live.png.

## Phase 3 proxy recovery and calendar safety follow-up

Actual stopped-proxy failure and a fresh separately approved recovery were demonstrated in the app. Proxy activation validates before replacement and recovers failed activation; calendar-only windows bind start bounds while unqualified network windows are blocked. Force-close does not claim physical firewall closure or stop running installations. Offline/platform/full-host/proxy lifecycle gates remain open. See [latest evidence and steps](patch-posture-phase3-platforms-2026-10-29.md#proxy-recovery-and-calendar-safety-follow-up) and [acceptance checkboxes](patch-posture-phase-acceptance.md#phase-3-proxy-recovery-and-calendar-safety-follow-up).

The live calendar follow-up also exposed and fixed missing worker enqueue. Queue-level tests passed; the app demonstrated OPEN followed by force-closed CLOSED, and obsolete demonstration jobs were cancelled through Jobs. P3-05d records this bounded evidence; complete Phase 3 remains open.

Compatibility follow-up: new windowed jobs require the authenticated agent runtime capability `calendar_window_start_check`. Older agents cannot silently ignore the new bounds. The capability is bound to approval/dispatch and independently rechecked under the node lock; ordinary unwindowed paths keep their existing availability. See the Phase 3 tracker for the final deployed qualification.

## Client demonstration with realistic reasons

Live explanatory walkthrough: 29 October 2026, Local Development, existing Ubuntu lab only. The fresh activities were a calendar example and an explicitly declined training request. Earlier actual proxy failure/recovery and offline rejection records were reopened in the live app; those executions were not rerun. No package installation was authorized by this walkthrough.

| Feature | Realistic example and purpose | Demonstrated result or boundary |
| --- | --- | --- |
| Calendar window | A reporting team approves a 30-minute maintenance period after reports finish. | Created the lab-only example for 12:15-12:45 Africa/Lagos; action history confirms successful open and normal close. Final CLOSED, not force-closed. A window record alone neither installs packages nor associates itself with node patch configuration. |
| Explicit node/mode/package scope | A change is intended only for one reporting server and liblzma5, rather than every active node or all packages. | Fresh request showed one lab, direct mode, liblzma5 and an approval expiry. Required dependencies may also change. |
| Approval and denial | The maintenance team postpones a proposed change before installation is authorized. | The training request was deliberately denied in the app. Its execution job ID is NULL, and its reason is patch approval denied. FAILED here represents denial, not a package-manager fault. |
| Required proxy selection | A company requires repository traffic through a named proxy. | Selecting proxy without a repository proxy disabled Save. Selecting the existing proxy enabled Save; the draft was then discarded without saving. |
| Connection failure | The approved proxy becomes unavailable. | Reopened actual earlier request f9eeb539: strict refresh failed with exit 100, no installation followed, promotion blocked. Read the reason to distinguish this from denial. |
| Fresh recovery request | Connectivity is restored and the operator reviews the change again. | Reopened a7347784: APPLIED / PKGS 0, because liblzma5 was already current. This is execution success, not a new package upgrade. |
| Verification and promotion | Before updating more reporting servers, required package, security and application health evidence must be established. | The successful record remains verification unknown / promotion blocked. Package-command success does not establish complete host health or remediation. |
| Proxy readiness | A proxy entry exists, but its process/ACL/upstream route may not work. | The Proxies page explicitly distinguishes recorded status from a live connection check. Its existing INSTALLING entry is not presented as healthy. |
| Offline restriction | A disconnected site must consume only approved local repository content. | Reopened the airgapped request 23b92d9c; its safety gate blocks execution until offline repository isolation is qualified. |
| Safe configuration activation and older agents | A bad proxy configuration must not destroy a working setup; an older agent must not ignore calendar bounds. | These are automatic backend protections qualified with the earlier isolated parser/rollback/capability tests. This walkthrough did not inject a new live proxy failure or modify an older/Windows agent. |

### Repeat the app walkthrough

1. Select Local Development and open Patch posture. The Windows tab means maintenance windows, not Microsoft Windows.
2. Choose Windows, Schedule window; supply a clear demo name, current local bounds and only the disposable lab node ID. Leave repositories empty for the calendar-only path. Schedule and open the record; refresh until the state changes. Close it after the demonstration and preserve its history. An associated node configuration is required for a patch request to use a window; membership alone is not that association. The current per-node editor does not expose window assignment, so do not present this record-only demonstration as a window-bound installation.
3. In Deployments, locate 29 October at 10:57:41, open Per-node and read the proxy failure. Compare with 11:09:00: APPLIED / PKGS 0 / verification unknown / promotion blocked. These are retained real executions, not fresh runs.
4. Open Config on the lab row. Explain direct, proxy and blocked airgapped modes. Select proxy without choosing a repository proxy to show disabled Save; select a proxy to show the explicit requirement is satisfied. Close without saving this teaching draft. Current settings affect future requests; they do not rewrite old deployment history.
5. Open Proxies and read its recorded-status warning. A queued or saved configuration is not proof of connectivity. Automatic rollback is not an interactive button on this page.
6. For an approval-only demonstration, choose Deploy patches, select only the lab, enter liblzma5, retain inventory refresh and write an explicit training-only reason that says the request will be declined. Submit once. Do not select all nodes or leave the package allowlist empty in this bounded demonstration.
7. In Approvals check Node, Mode and Package scope, plus expiry. Choose Deny and confirm for the training request. Verify Approvals returns to zero, then open its Deployment/Per-node reason. A real approved installation is a separate action requiring the intended reviewed scope and a working qualified route.

Fresh evidence: window `8339e35f-701a-4541-aa4c-437dc01d1fed`, named Client demo - reporting server maintenance (lab only); open job `8776a9d2-a234-4a4a-81f0-b988c65b9519` and close job `0e28588d-786f-4b09-acaf-1a2b216fae72` succeeded. Its force_closed_at remains NULL; no force-close is claimed for this example. A transient browser-control mismatch occurred while opening; actual action history was checked before interpreting the final CLOSED state.

Fresh training deployment `51c41a00-438b-40ae-9f4a-076ccc252f5a`, requested at **12:21:29 Africa/Lagos**, was intentionally denied, retained as failed with patch approval denied, and has no execution job. The lab still uses direct/no-proxy/no-window. The installed-package database and 12-entry acknowledged journal hashes stayed unchanged; no new installation or agent/configuration change occurred. Read-only database proof is `client-demo-final-proof.jsonl` in the ignored Phase 3 evidence directory.

Screenshots in `tmp/local/patch-posture-demo/phase3-20261029/`: `client-demo-calendar-closed.png`, `client-demo-failure-explained.png`, `client-demo-recovery-explained.png`, `client-demo-proxy-choice-required.png`, `client-demo-proxy-readiness.png`, `client-demo-pending-approval.png`, `client-demo-denied-no-install.png`. These private artifacts remain excluded from commits. Phase 3 acceptance is unchanged by this explanatory walkthrough; outstanding platform/offline/full-host/proxy lifecycle obligations remain open.

## Offline repository foundation - 29 October 2026

The existing Ubuntu container passed signed file-only APT refresh and read-only package simulation using the new `internal/offlineapt` package. Normal source parts, ambient APT configuration/hooks/proxy variables and network acquisition methods were excluded. The native positive case refreshed actual Ubuntu signed metadata with the existing proxy stopped; the HTTP trap and injected command hook were unused. Invalid signatures, changed or missing indexes, unavailable repositories, expired signed metadata and an unavailable package were rejected. A failed refresh also invalidated simulation eligibility despite retained index files.

This is checked as bounded P3-03g only. It does not implement or qualify offline package installation. P3-03e, parent P3-03 and Phase 3 remain open; the app continues refusing offline execution. [Detailed implementation, evidence and remaining work](patch-posture-phase3-platforms-2026-10-29.md#offline-repository-foundation---29-october-2026). No new VM, dependency, PowerShell script, enrollment or credential was created. Local test artifacts remain excluded from commits.

## Offline snapshot and archive checkpoint - 29 October 2026

Bounded P3-03h passed on the existing Ubuntu lab: exact requested versions and staged repository bytes are pinned to a manifest digest, with keyring and installed-state baseline checks. Real file-only archive acquisition passed with the proxy stopped; changed/missing archives, unavailable versions and an isolated missing-dependency case were rejected. These were simulation/download-only checks. Approval/dispatch integration, complete resolved dependency manifest, real offline installation and recovery remain open under P3-03e; airgapped execution remains blocked in the app. [Implementation and exact evidence limits](patch-posture-phase3-platforms-2026-10-29.md#offline-snapshot-and-archive-checkpoint---29-october-2026).

## Offline approval identity follow-up - 29 October 2026

The offline content identity is now carried in source through the request/persisted deployment policy, approval policy hash, action-plan diff, approval response and agent payload. It includes the manifest, installed-state and keyring hashes, repository selectors and exact requested versions. Changed identity fields alter the approval hash; malformed/mixed-mode content is refused. Snapshot preflight requires all approved fields to match its staged identity. Storage now unconditionally blocks offline dispatch even when legacy payloads omit runtime evidence, and the obsolete default-path dispatch fallback was removed.

This is tested preparatory plumbing, not an enabled offline workflow. No offline approval or install is allowed; no new acceptance parent was closed. Protected persistent staging, resolved dependency closure, operator review, actual install/journal/recovery integration and real remediation evidence remain required under P3-03e. [Detailed implementation and validation](patch-posture-phase3-platforms-2026-10-29.md#offline-approval-identity-follow-up---29-october-2026).


## Review patch assessment without a VM - 30 October 2026

1. Select the intended tenant. Open Patch posture and read its assessment coverage warning before interpreting finding counts.
2. From sidebar **Patch posture**, click **View management overview** beside Refresh. This opens the Control Room patch detail at `/console/control-room/patch-posture`. Use **Open source view** there to return to patch operations. Check the same coverage warning. Deployment counts and its activity score describe operations; they do not certify a clean or fully assessed estate. Refresh reloads coverage as well as the detail data.
3. Open Servers -> the intended node -> Recommendations. Read Assessment and its saved time, known matches, inventory completeness and coverage limitations before interpreting recommendations. The lab example has 109 package inputs and zero known matches while assessment remains partial.
4. Read Execution and verified outcome separately. Healthy package audit does not supply missing service/reboot evidence. Expand verification records to inspect the saved execution outcome and promotion decision.
5. An empty recommendation list does not establish that patching is unnecessary. An unavailable/error state requires restoring the data connection and reloading or reopening the tab; do not treat it as zero recommendations or a verified fix.

The VM-dependent acceptance checks remain deferred at the user's request. This procedure uses existing saved evidence and does not install packages or close full-host production gates.


## Register an existing proxy - 30 October 2026

1. Select the intended tenant, open Patch posture -> Proxies -> Register proxy.
2. Enter the approved existing proxy host, port and repository host list. Registration saves details only. It does not install Squid, change its ACLs, establish remote-client authorization or verify upstream access.
3. A new registration is recorded as registered with no validation timestamp. Verify repository connectivity independently from the intended target before reviewing any proxy-mode patch deployment. Historical status is not current readiness.
4. Managed installation, reconfiguration and removal currently return lifecycle unavailable. Keep the existing proxy/configuration intact; do not treat a queued or recorded status as proof of target work. Durable lifecycle execution and recovery remain P3-07d.

The live rejection demo retained the existing proxy and showed its failure reason. The registration draft was cancelled, so no new record or software installation was created.


## Proxy durability checkpoint demonstration - 30 October 2026

This checkpoint verifies the safety boundary while remote lifecycle remains disabled. It does not demonstrate successful remote installation/removal.

1. Select Local Development, open Patch posture, then Proxies. Read the lifecycle-unavailable notice. Registered or historical status is not a live connectivity proof.
2. In this disposable lab only, the retained proxy removal action returns an explicit unavailable error. Confirm that the record remains and cancel the dialog. Do not interpret the error as a queued or completed removal.
3. Open Servers and locate phase0-ubuntu-lab. Confirm recent heartbeat and agent version phase3-proxy-journal-20261030. Existing enrollment and installed packages were preserved.
4. Review P3-07f in the acceptance checklist for the bounded durable journal/database/receipt tests. Keep P3-07d unchecked: public endpoint integration, qualified capability advertisement, actual lifecycle, client ACLs and upstream qualification remain pending.

[Exact changes, test artifacts, hashes, live evidence and remaining work](patch-posture-phase3-platforms-2026-10-29.md#proxy-durability-foundation---30-october-2026).


## Managed proxy workflow - 30 October 2026

Use this workflow instead of the earlier gate-only removal demonstration. The current container lab supports registration/binding and truthful eligibility checks; actual managed service execution requires the declared Ubuntu/systemd host profile.

1. Select the correct tenant and open Patch posture -> Proxies. Register the enrolled proxy host's exact hostname on port 3128, with approved repository hosts. Registration records details; it installs nothing.
2. Click Manage on that record. Select the matching enrolled machine and verify its node ID against Servers. Binding is immutable and prevents substituting another machine in later requests.
3. Enter approved client CIDRs. The local demonstration uses 127.0.0.1/32, which grants no remote-client access. A production example such as 10.20.30.0/24 must be approved for that tenant's actual client network; it is not a universal default. Enter HTTPS probes for approved repository hosts using the host's managed certificate trust.
4. Bind management host. The app saves revision 1 and checks current runtime eligibility. The lab displays Host qualification required because it has no systemd; review buttons are disabled and no job is queued. Do not work around this by editing capability labels.
5. On a suitable disposable systemd host, a new installation also requires an exact Squid version from the approved repository/change plan. Review installation shows the bound node, revision, repositories, clients, probes and version. Required dependencies may be installed. Submit only after reviewing that scope.
6. For an existing configuration, use Review reconfiguration. The agent preserves the original configuration privately, checks ownership/drift, parses before activation and verifies service/listener/HTTPS access. Changing policy requires a new revision and review; retries cannot silently expand scope.
7. Follow Latest proxy job until terminal. Running means pending; succeeded means the recorded action passed its required proof, not continuous health or fleet production readiness. Inspect the recorded validation time and actual repository access from a client before a patch rollout.
8. Before removal, reassign every proxy-mode client in its per-node settings. Review removal explains that it stops/disables/masks the managed service and restores the original configuration while retaining packages and history. Failed or unknown removal is not success.
9. On expiry, agent restart, drift or failed cleanup, inspect the target's package-manager/service/configuration state and retained journal/marker. Do not delete the journal, manually mark an unknown operation successful or automatically repeat its installation. Use a fresh reviewed recovery only after the original action has a reconciled target receipt. Unverified installations stay persistently masked; operator recovery must account for that mask and the original configuration backup.
10. Retired bindings, addresses and private ownership records retain history. Re-provision through a fresh reviewed registration/binding and reconfiguration of the verified restored baseline, rather than reusing an old job.

[Implementation, exact retained tests, live record IDs and remaining host qualification](patch-posture-phase3-platforms-2026-10-29.md#managed-proxy-implementation-and-qualification---30-october-2026).


Repository probe clarification: choose the approved HTTPS resource that returns HTTP 2xx directly. A 301/302/307/308 redirect, authentication page redirect or HEAD error will fail readiness. Review and authorize the final repository URL explicitly rather than disabling certificate checks or enabling automatic redirect following.


Proxy list status clarification: Legacy / unverified means the historical saved status lacks managed lifecycle evidence. Registered / unverified means details or host binding exist without an installation request. Awaiting target result identifies a real pending job but does not assert installation started. Verification recorded means the retained checks passed at the displayed time; verify current client access before rollout. Missing evidence must never be interpreted as a healthy proxy.

Docker can run the real proxy/client/repository and durable software fixtures. The existing ordinary enrolled container has no systemd, so its lifecycle controls remain unavailable. Container restart evidence is not host reboot or power-loss evidence; keep those acceptance checks open.


6 November 2026 OIDC recovery update: bounded discovery retry and signing-key outage/rotation checks passed, including race tests and visible main4173 SSO recovery without API restart. Evidence and limits: [organization identity record](patch-posture-organization-policy-2026-11-03.md#oidc-discovery-and-signing-key-recovery---6-november-2026-bounded-verification-passed). Intended-provider qualification and early revocation stay open; Phase4 remains open.


6 November 2026 SSO landing update: local Vite root refresh repaired and demonstrated on main4173;20 focused tests, TypeScript, production asset build and dev/preview HTTP checks passed. See [identity evidence](patch-posture-organization-policy-2026-11-03.md#sso-landing-route-consistency---6-november-2026). Local landing item checked; production ingress query/refresh qualification added unchecked. Real-provider/revocation and Phase4 remain open.


6 November 2026 Nginx routing update: repository base redirects now preserve queries; both Nginx variants passed16 isolated routing checks and visible built-app login/invalid-callback demonstration. [Evidence and fixture limits](patch-posture-organization-policy-2026-11-03.md#nginx-ingress-routing---6-november-2026). Implementation child checked; actual intended ingress deployment and Phase4 remain open.


6 November 2026 Users access-denied update: P4-08b.3d.6a.3u checked after15 focused tests, TypeScript/lint/build and live existing Operator403/Admin200 verification on main4173. Counters/cached directory/edit controls are hidden for denied access. [Steps and evidence](patch-posture-organization-policy-2026-11-03.md#users-access-denied-view---6-november-2026). Profile Account .3v and parent identity/Phase4 remain open.


6 November 2026 scope correction: the owner withdrew the new multi-organization SSO expansion. Its connection/isolation/onboarding checklist additions, configurable Entra token-profile adapter, examples and design were removed. These are not Phase4 completion gates. Original single-provider API-token verification, recovery, routing, Account and callback fixes remain. Original acceptance requirements and deferred host/provider checks retain their existing status.
