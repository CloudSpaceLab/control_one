# Control One teammate test release

Last reviewed: 21 December 2026. This is an internal test release, not bank production approval. Use a dedicated test environment and synthetic or approved test data. Patch installation is limited to an approved lab host.

## Release gate and sequence

- [x] TR-01 Establish scope: onboarding, collected logs, alerts, analyst/supervisor review and forensic PDF; treat patch execution as lab-only.
- [x] TR-02 Inspect the current branch and working tree. Branch `0y3/Me/patch-posture-review`, HEAD `15025595c4cd3df5af8ed33b47d02ae93a8e7174`; uncommitted agent, backend, report and local changes must be reviewed before defining the candidate. HEAD alone does not include all current fixes.
- [ ] TR-03 Choose the dedicated test host, owner, access route, DNS/HTTPS, backup destination and rollback owner. No target server has been provided. Keep access private; do not expose the local developer stack.
- [ ] TR-04 Contain the tracked local credentials and prevent recurrence. Confirm exposure and ownership, rotate usable credentials, provide isolated test secrets, and agree repository-history handling with the owner. Never copy credentials into the release or this checklist. See [masterplan P0](bank-siem-production-masterplan.md#open-acceptance-items-from-the-15-december-2026-repository-review).
- [ ] TR-05 Review the working tree and define a reproducible candidate, with exact source revision, included changes, build artifacts and test evidence. Preserve unrelated work and never include local credentials, lab databases or demo outputs.
- [ ] TR-06 Pass focused automated tests and build the candidate. Record commands, exit codes and output locations below. The full root Go test is separately affected by retained source snapshots under `tmp/local`; preserve them while resolving the discovery problem.
- [ ] TR-07 Verify the local end-to-end path on the actual candidate: sign in, onboard a test server, collect a fresh event, trigger an alert, analyst disposition, independent supervisor review and PDF export. Record evidence and limitations; prior demonstrations are historical, not current release qualification.
- [ ] TR-08 Prepare the target: dedicated secrets and accounts, controlled network access, database migration and backup, service health, storage, rollback and version records. Verify restore on the intended environment before inviting the tester.
- [ ] TR-09 Deploy the verified candidate using the approved test-server path; record exact versions, migrations, health and rollback reference.
- [ ] TR-10 Repeat TR-07 on the test server with normal accounts and an independent supervisor; verify the PDF and permissions. Do not claim this based solely on local tests.
- [ ] TR-11 Give the teammate a private URL, individual least-privilege account and the tester checklist below through the team's approved channel. The user sends invitations or supplies explicit authorization for messages.
- [ ] TR-12 Triage tester findings and retest fixes; record the candidate and the remaining limitations.
- [ ] TR-13 Inventory and qualify the whole app for this release. Map every current route and feature to its owner, allowed test actions, test data, role, status (ready / limited / untested / unavailable) and evidence; do not infer readiness from the existence of a screen. Test shared authentication, tenant isolation and error handling for each applicable area. This expands the initial core-journey checklist to satisfy the user's whole-app testing request.

## Whole-app feature inventory for TR-13

The following groups are drawn from `ui/src/App.tsx` and are **not yet release-qualified**. Review redirects, hidden/admin pages, settings and API-only capabilities as well as the menu; add missing areas rather than treating this list as exhaustive. Use controlled fixtures and do not perform destructive actions, external notifications, real patching or integrations against live systems.

- [ ] Sign-in, accounts, tenants, roles, access, sessions, settings, audit and secrets.
- [ ] Control Room, search, saved searches, knowledge graph, entity investigation and Ask AI; qualify external data-sharing controls before using AI.
- [ ] Server enrollment and fleet, server detail, logs, inventory, telemetry, server investigations and reports.
- [ ] Alerts, detection rules, evidence, analyst and supervisor review, cases and team activity.
- [ ] SIEM coverage, observability, network and exposure, network devices, web-server controls, and threat information.
- [ ] Patch posture, packages, recommendations, jobs, templates and hypervisors. Only use a disposable approved lab for action or installation tests; P4-08b remains first.
- [ ] Governance, compliance, evidence, reports, data security, misconduct and Finacle access. Confirm whether integrations are real, configured, simulated or unavailable.
- [ ] Offline bundles, public trust/intake pages and any API-only or administrative surfaces not in the normal menu.

## Tester's walkthrough

1. Sign in and open **Servers**. Verify an approved test server is online and shows recent activity.
2. Open its logs and confirm a newly generated, harmless test event appears with its source and timestamp.
3. Open **Alerts** and locate the alert created by the agreed test rule. Inspect the contributing evidence.
4. As the analyst, record a disposition and supporting evidence, then submit for supervisor review.
5. As a different authorized supervisor, review the same alert and verify the appropriate result and audit trail.
6. Export and open the alert forensic PDF. Check its alert identity, timestamps, findings, evidence references and limitations.
7. Open **Servers → server → Forensics**, open or create an investigation, and export its PDF. Check the time range and evidence coverage.
8. Record the page, action, expected result, actual result, time and a screenshot for each issue. Do not use real customer data or run patch installation outside the approved lab.

## Evidence and current constraints

- On 21 December the user confirmed that the target host was not yet available. An initial restricted network check could not reach the local ports; a subsequent permitted check returned HTTP 200 for `http://127.0.0.1:4173/console/` and `http://127.0.0.1:8443/healthz`. Existing control-plane and PostgreSQL containers were running, and PostgreSQL reported healthy. The existing inbuilt tab displayed Cloudspace's saved investigation and evidence coverage. This is not a fresh end-to-end release test or a teammate-accessible server.
- The prior Cloudspace public-origin country proof and full outage/backlog evidence remain open in [PDF acceptance](pdf-design-acceptance.md). Do not imply country or completeness where evidence is unavailable.
- Follow P4-08b identity/permissions first for Patch Posture; full-host prerequisites remain open in [Patch Posture acceptance](patch-posture-phase-acceptance.md).
- The working-tree whitespace check `git -c core.safecrlf=false diff --check` passed. From `ui`, `npx --no-install vitest run src/pages/Alerts.test.tsx src/features/server-forensics/ServerForensics.test.tsx src/features/server-forensics/report.test.ts` passed (3 files, 53 tests), output `tmp/local/test-release/ui-tests.log`.
- From `ui`, `npm run build` passed, including TypeScript compilation and the Vite production build; log `tmp/local/test-release/ui-build.log`.
- From `controlplane`, `go test -p 1 ./internal/server -run 'TestAlertDisposition|Test.*Investigation|TestValidateIngestedEventContract' -count=1 -timeout=180s` was interrupted after an extended silent wait. It was restarted with `GOPROXY=off`; its final status is pending, log `tmp/local/test-release/backend-tests-offline.log`. Confirm completion before marking TR-06. A passing test does not qualify deployment or a live walkthrough.
