# Role and authority evidence refresh — 15 December 2026

Acceptance reference: P4-08b.3d.6a.3p.3e.4r.1 in the [phase tracker](patch-posture-phase-acceptance.md). This is a breakdown of existing identity evidence presentation, not a new provider integration.

## Problem and implementation

The role-source panel retained its old effective-role, grant and execution-authority snapshot while requesting updated evidence. Its Refresh button was busy, but the snapshot itself did not explain that its current state was being rechecked. A late superseded request also had no explicit response-order guard.

`GlobalRoleSources.tsx` now withdraws the previous snapshot and its source-review controls immediately on a read refresh. An accessible loading status explains that evidence is unavailable until the check completes. Only the latest load generation may publish evidence, an error or the end of loading. Effect cleanup invalidates pending reads when the identity changes or the panel closes. Failed refreshes keep old evidence unavailable and permit a fresh retry. Existing source mutations and backend authorization rules are unchanged; the separate global-role edit form retains its existing reviewed-revision/write-time checks.

## Validation

Commands ran from `ui` using the installed dependencies:

```text
node node_modules/vitest/vitest.mjs run src/features/patch-management/GlobalRoleSources.test.tsx src/pages/Users.test.tsx --maxWorkers=1 --minWorkers=1
node node_modules/typescript/bin/tsc --noEmit
ESLINT_USE_FLAT_CONFIG=false node node_modules/eslint/bin/eslint.js src/features/patch-management/GlobalRoleSources.tsx src/features/patch-management/GlobalRoleSources.test.tsx
```

- Final focused test run: 23 tests passed across two files; no failures. The four new cases cover delayed refresh withdrawal, failed refresh followed by successful recovery, and late superseded success/failure after selecting another identity. Existing source expiry, reviewed mutation, migration and Users permission/conflict cases also passed.
- TypeScript completed successfully, including a final run after the cleanup-ref adjustment.
- Direct scoped ESLint completed with zero source warnings/errors. Its existing configuration-deprecation notice remains. The repository lint wrapper ignores supplied file arguments; it performed a broader scan before the direct scoped command was used. An unrelated existing ProxyManagementDialog warning was not changed.
- Initial restricted execution could not open linked dependencies; the authorized run with dependency access passed.
- No new production asset build or backend deployment was needed for this TSX-only change. The existing local Vite development server loaded the source change, verified by the new visible loading text.

## Live demonstration and repeat steps

The visible in-app browser used `http://127.0.0.1:4173/console/users`, the existing signed-in administrator session and the existing six accounts. The selected tenant was Disposable Patch Lab 2026-12-15; the screen explicitly describes these roles as global, across tenants.

1. Open Users & Roles and choose Edit Roles for `sso-reviewer@phase4.invalid`.
2. While its request is pending, the panel shows **Refreshing role and authority evidence. Previous evidence is unavailable until this check completes.** The previous source/authority snapshot is absent. This loading state was observed in the live browser DOM, without network interception or fault injection.
3. On completion, effective global role remains Viewer, its source is authentication, its provider binding is retained, and the authority connection is not configured. The panel states **SSO-backed unattended execution remains blocked** and **This status does not authorize a patch**.
4. Use Refresh to retrieve the evidence again. The refreshed result preserves the same restrictions. A fast successful response need not leave the loading state visible long enough to read.
5. Cancel, then open Default Operator. The live loading state is followed by Operator evidence and its existing unknown-origin review requirement. The SSO user's authority panel is not carried across. No ownership action is applied.
6. Cancel and reopen the SSO reviewer. Its own Viewer/authentication evidence and blocked execution status return. The browser remains on this evidence panel without unsaved permission changes.

No account, grant, password, policy, approval, schedule or package was changed by the demonstration. Delayed failures and superseded responses were tested automatically; they were not injected into the live browser. Screenshots were displayed in this chat. The browser runtime refused local screenshot-file writes with EPERM, so no local screenshot file is claimed. The retained step/result record above and the test definitions are repository evidence.

## Acceptance and remaining limits

The bounded refresh child .3e.4r.1 is checked. Parent P4-08b, .3e.4 configured/permitted authority demonstration, actual organization-provider qualification, and full Phase 4 remain open. This UI read does not query upstream current authority, grant permission, authorize a patch or prove provider revocation handling. Existing provider/host prerequisites and the withdrawn multi-organization scope are unchanged.

Work is uncommitted. The proposed focused commit is `fix(identity): withdraw stale authority evidence during refresh`; review only the two component/test files and the relevant documentation hunks, keeping unrelated working-tree changes separate.
