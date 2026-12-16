# Current work handoff

Last updated: 16 December 2026, Africa/Lagos.

## Current objective

- User authorized continuation of the next P4-08b acceptance item through implementation/tests/live demo. Before a NEW commit/push, present files and detailed message for approval. Keep tabs open and identify each environment before switching.
- Completed coherent LDAP session-role snapshot child .3d.7a and TLS prerequisite .7a.tls: regression reproduced before fix; focused PostgreSQL/auth/server checks passed; isolated4175 live real-directory CISO→old-session denial→fresh Viewer→Users restriction passed. Original LDAP membership restored and reviewer signed out. [Current evidence and limits](patch-posture-directory-session-2026-12-16.md).
- Completed and pushed identity refresh child .3e.4r.1. Continued .3e.4a provider-evidence review and .ui presentation: exact audit link/filters, historical/no-evidence explanation, accessible labels, identity resource rendering, opaque readable role dialog and action-specific review fields. [Evidence and exact limits](patch-posture-provider-evidence-2026-12-15.md).
- Follow the Phase 4 order in [the acceptance tracker](patch-posture-phase-acceptance.md): P4-08b identity/permissions first, then P4-08a, P4-08c, P4-08d, P4-08f–h, P4-08i, and recommendations/rollout. Phase 4 remains open.

## Git checkpoint

- Verified branch: `0y3/Me/patch-posture-review`.
- HEAD `2ee047dbc2b267bed6a49006f815848b6316f521` — fix(identity): withdraw stale authority evidence during refresh. Pushed to origin/0y3/Me/patch-posture-review and verified with `git ls-remote` this session. Eleven reviewed files/selected doc hunks only; unrelated earlier edits preserved.
- Working tree is dirty. Preserve existing docs, online APT source changes, local Compose/data files and UI metadata changes. Offline-bundle and scheduler source changes previously noted are no longer dirty; inspect current Git rather than assuming ownership.
- New uncommitted work after that push: GlobalRoleSources.tsx/test (audit link/readable authority facts/action-specific review fields), Audit.tsx/test (exact filters/help/labels/resource rendering), Users.tsx (opaque dialog/header and readable title), provider-evidence document and related tracker/handoff/AGENTS updates. Review these separately from unrelated changes before another commit/push.
- New 16 December uncommitted source: auth/ldap_session_guard.go, ldap_session_guard_test.go (new), ldap_disposable_integration_test.go; storage/directory_role_sources.go, directory_session_roles_test.go (new); server/server.go. No migration. Separate this LDAP fix from prior UI work and unrelated dirty files.

## Latest acceptance evidence

- Today's committed documentation records explicit Direct window binding and a disposable Ubuntu VM run reaching `verified fixed · promotion eligible` after a supervised reboot.
- Evidence and repeat steps: [Direct VM demonstration](patch-posture-real-package-demo.md#direct-patch-verification-on-an-ubuntu-vm).
- Still open: explicit Proxy linked-window live acceptance, automatic VM agent reconnection after reboot, installation interruption/power-loss recovery and broader supported-scope qualification.
- These are recorded historical results, not fresh runtime checks in this session. Do not infer complete Phase 3/4 or production readiness.
- The canonical checked/unchecked items and detailed identity prerequisites remain in [the acceptance tracker](patch-posture-phase-acceptance.md). Do not maintain a duplicate checklist here.

## Next concrete action

- Current .3d.7a/.tls are checked; review immutable directory identity binding under .3d.7 next, before relaxing queued authority restrictions. Do not repeat the now-passed interactive revocation demo as if it closes the parent. Detailed statuses belong in the canonical tracker.
- Before another commit, propose a separate LDAP commit `fix(auth): read LDAP session authority from one snapshot` with the six Go files, new dated evidence and selected related-document hunks. Prior provider-evidence UI commit proposal `fix(identity): clarify authority review and scoped audit navigation` remains uncommitted/unapproved. No new push authorized until review.
- P4-08b .3e.4 configured/permitted execution and actual organizational provider qualification remain open: no supported organization adapter/approved connection is supplied, and no permission should be fabricated to force a pass. Directory identity/group reconciliation (.3d.7), queued directory authority (.3d.8) and wider failure qualification (.3d.9) also remain open; do not claim only external work remains. Continue those in the existing identity-first order after reviewing their exact criteria.
- Separate implementation gaps from intended-provider/environment qualification. Do not add withdrawn multi-organization SSO scope or close external prerequisites using local fixtures.
- If the user instead requests the earlier commit review, requested commit is `ca8301bcadc8ff0fbbfbb63d2ec68afa54a4fa4f`. Opening it does not authorize checkout/reset/revert.

## Working constraints and runtime references

- User expects realistic organization workflows, independent normal-account approvals, live in-app demonstrations and checked/unchecked acceptance reporting for fixes.
- Keep existing tabs open per the user's clarification. Announce the environment and purpose before switching: main app4173 versus isolated audit-review lab4180. Do not close the lab tab just to reduce tab count.
- Complete the authorized fix before the acceptance demonstration; if tests/demo expose an issue, fix it, rerun affected checks and continue from the failed step. Only genuine blockers justify leaving required work open; record them explicitly.
- Add newly discovered acceptance gaps before pursuing them; keep related Markdown evidence current and parent items open until their criteria pass.
- Preserve existing working PowerShell scripts; do not create new `.ps1` files. Preserve Windows agent configuration and enrollment.
- Existing startup command: `.\scripts\local.ps1 start`. Do not run it just to resume.
- Main4173 remains unchanged by the LDAP candidate. Current isolated UI4175 targets API18445, container `controlone-directory-snapshot-api-20261216`, DB `controlone_ldap_demo_20261104`; real directory `controlone-ldap-isolated-20261104` has no published LDAP port. Current UI uses existing Vite with CONTROL_ONE_API_URL=http://127.0.0.1:18445, port4175/strictPort; command session25595 was running. Verify before reuse. Prior UI4180/API18458 references are historical.
- Candidate SHA256 D3B7CD883A52DE57325BD11036DCC44EF818E610C6283370238636BF79EC80A4. Build/runtime config and raw JSONL logs are ignored under tmp/local/patch-posture-demo/directory-session-20261216/. TLS fixture expires 17 December05:33:17UTC; old config retained. Trust isolated CA only; never skip verification or change main trust to reuse it.
- Latest tests: auth13 passes/one initially skipped real-directory test; trusted real-directory/session final10 passes/no skips; dedicated PostgreSQL4 passes across two runs; server LDAP/global-audit11 passes; expected pre-fix privilege failure and untrusted-CA rejection retained; candidate build passed. See dated evidence for test selectors and paths. Prior33 UI tests/type/lint/bundle passed unchanged; do not rerun without changed inputs/reason.
- Live native computer-use demo completed in in-app browser on4175. Profile showed CISO, group removal forced sign-in with directory-change message, new profile showed VIEWER, Users denied administration. Exact LDAP group baseline restored and account signed out. Tabs preserved. Screenshot archive write returned EPERM; images displayed live, no saved archive claimed.
- Dedicated in-app browser tool is unavailable; current demo used node_repl @oai/sky native Windows actions per computer-use instructions. Escape stops automation; honor it. Node state may expire. Do not print credential objects. Use returned windows/screenshots and observe after each action; no browser script injection or denied fault-injection retry.
- Local credential inventory path: `tmp/local/credentials.json`. Never reproduce its contents in this note, logs or chat.
- Review file list and detailed commit message with the user before a new commit. Do not include unrelated runtime/generated files. Past commit or credential approvals are not blanket authorization for future publishing.
- Multi-organization SSO expansion was explicitly withdrawn; retain the existing single-provider scope.
- A previous browser fault-injection action was denied. Do not retry or bypass that refusal; normal authorized navigation/demonstrations are separate.
