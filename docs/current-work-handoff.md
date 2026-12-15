# Current work handoff

Last updated: 15 December 2026, Africa/Lagos.

## Current objective

- User authorized continuation through the next actionable P4-08b fix, tests and live demo, with commit details reviewed before publishing.
- Completed bounded identity refresh child .3e.4r.1: previous role/authority evidence is withdrawn during refresh; superseded/closed-editor reads cannot publish. Tests and normal-account live demo passed. [Evidence and exact limits](patch-posture-identity-refresh-2026-12-15.md).
- Follow the Phase 4 order in [the acceptance tracker](patch-posture-phase-acceptance.md): P4-08b identity/permissions first, then P4-08a, P4-08c, P4-08d, P4-08f–h, P4-08i, and recommendations/rollout. Phase 4 remains open.

## Git checkpoint

- Verified branch: `0y3/Me/patch-posture-review`.
- Latest verified HEAD: `8324ccae` — fix(patch): clarify scheduler denial reasons. Other new commits are `bf5c4020` (signed-feed publication) and `0a53aa33` (VM checklist placement). These appeared after the earlier remote check; current GitHub tip was not queried in this continuation.
- Working tree is dirty. Preserve existing docs, online APT source changes, local Compose/data files and UI metadata changes. Offline-bundle and scheduler source changes previously noted are no longer dirty; inspect current Git rather than assuming ownership.
- New uncommitted work: GlobalRoleSources.tsx/test, identity-refresh evidence document, relevant tracker/reference/handoff updates, and the previously requested AGENTS.md instructions. No new commit/push.

## Latest acceptance evidence

- Today's committed documentation records explicit Direct window binding and a disposable Ubuntu VM run reaching `verified fixed · promotion eligible` after a supervised reboot.
- Evidence and repeat steps: [Direct VM demonstration](patch-posture-real-package-demo.md#direct-patch-verification-on-an-ubuntu-vm).
- Still open: explicit Proxy linked-window live acceptance, automatic VM agent reconnection after reboot, installation interruption/power-loss recovery and broader supported-scope qualification.
- These are recorded historical results, not fresh runtime checks in this session. Do not infer complete Phase 3/4 or production readiness.
- The canonical checked/unchecked items and detailed identity prerequisites remain in [the acceptance tracker](patch-posture-phase-acceptance.md). Do not maintain a duplicate checklist here.

## Next concrete action

- Review the focused identity-refresh file list/message with the user before committing. Proposed message: `fix(identity): withdraw stale authority evidence during refresh`. Separate existing documentation hunks and unrelated APT/runtime changes.
- Next P4-08b parent gap remains .3e.4 configured/permitted authority workflow; the main authority connection remains unconfigured. Actual organizational provider qualification requires the intended provider's supported contract and approved connection. Read the current unchecked children before choosing another bounded implementation item; do not repeatedly re-demonstrate the already-qualified refresh.
- Separate implementation gaps from intended-provider/environment qualification. Do not add withdrawn multi-organization SSO scope or close external prerequisites using local fixtures.
- If the user instead requests the earlier commit review, requested commit is `ca8301bcadc8ff0fbbfbb63d2ec68afa54a4fa4f`. Opening it does not authorize checkout/reset/revert.

## Working constraints and runtime references

- User expects realistic organization workflows, independent normal-account approvals, live in-app demonstrations and checked/unchecked acceptance reporting for fixes.
- Complete the authorized fix before the acceptance demonstration; if tests/demo expose an issue, fix it, rerun affected checks and continue from the failed step. Only genuine blockers justify leaving required work open; record them explicitly.
- Add newly discovered acceptance gaps before pursuing them; keep related Markdown evidence current and parent items open until their criteria pass.
- Preserve existing working PowerShell scripts; do not create new `.ps1` files. Preserve Windows agent configuration and enrollment.
- Existing startup command: `.\scripts\local.ps1 start`. Do not run it just to resume.
- Main app verified live at `http://127.0.0.1:4173/console/users`, IAB browser 2/tab 1. Existing administrator session; left on SSO reviewer role-source evidence. Vite source update verified by new loading text. Backend version/API health not independently checked for this TSX-only change.
- Validation: 23 focused GlobalRoleSources/Users tests passed; final `tsc --noEmit` and direct two-file ESLint passed. Evidence doc records commands. Screenshots shown in chat; CUA local screenshot writes denied EPERM, no local screenshot artifact claimed.
- Local credential inventory path: `tmp/local/credentials.json`. Never reproduce its contents in this note, logs or chat.
- Review file list and detailed commit message with the user before a new commit. Do not include unrelated runtime/generated files. Past commit or credential approvals are not blanket authorization for future publishing.
- Multi-organization SSO expansion was explicitly withdrawn; retain the existing single-provider scope.
- A previous browser fault-injection action was denied. Do not retry or bypass that refusal; normal authorized navigation/demonstrations are separate.
