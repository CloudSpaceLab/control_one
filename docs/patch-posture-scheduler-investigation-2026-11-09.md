# Scheduler investigation — 9 November 2026

This work supports P4-08b.3d.6a.3t. It does not close Phase 4 or the earlier unexplained scheduler failure.

## Findings

The retained project documents report an earlier combined scheduled-dispatch failure with the message `schedule is cancelled, not due, expired or policy revision changed`. Searching retained local text/log/JSONL evidence did not find that original failure trace. A separate 6 November failure is retained: the disabled-account check denied execution correctly but used a changed error message. That later message regression was already fixed; it is not evidence of the original failure's cause.

The generic state message combined four distinct conditions. The implementation now returns specific safe messages for a no-longer-pending schedule, changed policy revision, expired authorization, or a future start time. No authorization condition is relaxed. Exact start time is allowed; exact expiry time is refused. Expiry takes precedence over not-due when both bounds are invalid.

Scheduler fixtures now register failure-only diagnostics recording application/database time, run ID/status/revision/start/expiry, current policy revision, approval status and job count. Diagnostics are restricted to the dedicated disposable test database. They do not log provider tokens, credentials, package payloads or production records.

## Verification

Three combined shuffled runs used seed 20261109 against the existing isolated database `controlone_patch_security_test_p4_identity_20261106`. The selected scheduler, execution-authority, authentication-migration/role, organizational-execution and global-role tests produced 156 passing test/subtest results, zero failures and zero skips. This is a bounded nonreproduction, not a diagnosis. The structured result is retained at `tmp/local/patch-posture-demo/scheduler-investigation-20261109/combined-shuffle.jsonl`.

The final targeted run passed 25 test/subtest checks with zero failures/skips and separately verifies the exact new database refusal messages and rollback/duplicate-dispatch path after the test diagnostic assertions were finalized. Results are retained in `final-diagnostics-tests.jsonl`. The separate candidate build log is `build.txt`.

## Live application walkthrough

The existing main app at http://127.0.0.1:4173 was used; the old 4175 tab was unreachable and was not treated as the running application. Signed-in Default Admin selected Patch posture → Review policy & ownership → Scheduled and automatic execution checks → Test selected targets for automation readiness.

The real saved policy remained operations revision 7, effective mode recommend_only. There were no pending exact approvals to schedule. The readiness response for phase0-ubuntu-lab was blocked because service health is unknown and service inventory is incomplete. Screenshot: `live-readiness-blocked.png` in the same evidence directory. No policy was saved, no schedule/approval was created, and no package was installed. The expired vulnerability-feed warning and existing host requirements remain valid blockers; their evidence was not overridden.

This live walkthrough demonstrates the existing readiness boundary. It does not demonstrate each new scheduled-run refusal message against a live installation: those branches are verified in isolated database tests. Do not present readiness evidence as a permitted scheduled installation or authority-provider qualification.

## Remaining status

Keep .3t open. Without the original trace or a reproducible failure, the original cause is unproven. Distinct denial reasons and retained diagnostics will make a recurrence actionable. Keep actual-provider execution qualification, the previously declined browser network-fault demonstration and deferred full-host requirements open. No commit or push is implied by this investigation; new changes require the normal reviewed commit workflow.


## Candidate readback

The tested diagnostics candidate was built successfully and loaded using the existing scripts/local.ps1 startup path and local candidate override. No new script or schema migration was introduced. The local API health returned 200. The same live readiness button was pressed after the restart and again refused phase0-ubuntu-lab for unknown service health/incomplete inventory while the saved mode remained recommend_only. The final screenshot and candidate SHA-256 are retained with summary.json. The four new scheduled-run denial messages were qualified through isolated PostgreSQL tests, not by creating a live install request with missing prerequisites.

Checked: .3t.1 diagnostic improvement and .3t.2 shuffled combined qualification. Unchecked: the original .3t cause/closure, actual-provider live execution and deferred host qualification. Future recurrence evidence should include the new diagnostic JSON, test seed/name, application/database timing, current revision, run status and exact refusal text; never capture tokens or credentials for this investigation.
