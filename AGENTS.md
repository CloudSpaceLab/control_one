# Acceptance tracking

When work is guided by an acceptance checklist, add newly discovered gaps to the relevant checklist as distinct, actionable, unchecked items. Explain how each gap relates to the existing requirement, and distinguish a breakdown of an existing requirement from newly expanded scope.

Keep checklist status and related documentation current as work progresses. Mark an item complete only when its stated implementation, tests, demonstrations, and evidence have actually been completed; record the evidence and any remaining limitations. Keep parent items open until their acceptance criteria are met.

When reporting work for acceptance, show the relevant checked and unchecked items, and demonstrate the change live in the application when the user has requested a demonstration. Clearly state when a demonstration has not happened or the change is not yet available in the app.

For patch-posture Phase 4, follow the agreed execution order recorded in `docs/patch-posture-phase-acceptance.md`. Keep the current P4-08b identity/permissions work first, and retain deferred host requirements as open prerequisites.

# Fix, test and live demonstration workflow

Carry each authorized fix through the full acceptance scope before reporting it complete. Do not stop after a partial implementation, passing build or background-console check when the requested workflow also requires live application evidence.

1. Identify the relevant acceptance items, reproduce the problem and implement the complete solution across the affected components. Register discovered gaps as required above; avoid unrelated scope expansion.
2. Run meaningful focused tests and required checks before demonstrating the completed workflow. Use tests during implementation where useful; do not postpone necessary validation until the end.
3. Load the verified changes into the intended local app using the existing working startup/deployment path. Verify the running version so the demonstration exercises the fix.
4. Demonstrate the realistic end-to-end workflow live in the user's in-app browser, using normally authenticated accounts, proper tenant scope and the required independent approvals. Show expected allowed and denied outcomes and explain the practical purpose and steps. Before switching demo tabs, identify the environment and URL/port (main app versus isolated lab) and explain why the switch is needed. Preserve the user's tabs; do not close demo tabs merely to simplify the presentation when the user has asked to keep them. Background console evidence alone does not satisfy a requested app demonstration.
   Before each meaningful lab setup or demonstration step, explain what will happen, why it is needed and what result the user should look for. Clearly identify automated terminal tests and live application demonstrations when reporting either result.
5. If testing or the demonstration exposes another issue within the authorized scope, record it, fix it, rerun the affected checks, and resume the demonstration from the failed step. Repeat until the applicable workflow and acceptance criteria pass; do not merely report that it is not working when a fix is possible.
6. Retain evidence, update the acceptance checkboxes and related Markdown documents, and refresh the handoff. Report what is checked, what remains unchecked, and any limitations; distinguish implemented, tested, deployed and demonstrated status.

Continue authorized work without unnecessary confirmation. If a genuine external dependency, unavailable resource, denied permission or required user decision prevents completion, finish unaffected work, document the exact blocker and next action, and keep the affected items unchecked. Never bypass a denial, invent evidence or mark an item complete just to close the task. Give concise progress updates during sustained work rather than waiting until the final report.

# Token & Context Management

- **Targeted Reads:** Do not dump full directory trees or entire large files. Use `rg` searches and specific line ranges; read a whole file only when it is small or the task genuinely requires its full contents.
- **Scoped Commands:** Default to tests and lint checks covering modified files/components and affected behavior. Scope type-checks where the tooling supports it. Run broader integration, project type-checks or builds when required by the change, acceptance criteria, repository tooling or discovered risk; token savings must not skip necessary checks.
- **Tool Output Filtering:** Bound verbose CLI/build output using `rg`, `Select-Object -First/-Last`, or equivalent filtering. For long runs, retain full logs in an appropriate local evidence location and show the result, relevant errors and log path. Preserve the actual command exit status; filtered output is not proof of success.
- **Minimal Diffs & Output:** Make surgical edits rather than full-file rewrites. Keep responses brief, avoid repeating unchanged code, and summarize results with file/evidence references.

# Session continuity and token efficiency

Maintain one compact handoff in `docs/current-work-handoff.md`. It is a resumable working note, not a second acceptance checklist. Keep acceptance status and evidence in the authoritative trackers and link to their exact sections instead of copying them. Keep the handoff within roughly 100 lines; replace stale information rather than appending a session transcript.

At the start of resumed work:
1. Read this file and the handoff first. Identify the latest user request and any changes to scope or authorization.
2. Verify the actual branch, HEAD and working-tree status. Treat saved runtime, browser, process and remote status as historical until checked when needed. Do not fetch, restart services or change files merely to resume.
3. Read only the relevant acceptance item and source files. If the handoff is missing, stale or conflicts with the repository, reconstruct the minimum necessary context from Git and the authoritative checklist; do not invent completed work.
4. Continue the next authorized action without asking the user to repeat information already recorded. Ask only for genuinely missing decisions or required authorization.

Update the handoff after meaningful milestones, before ending a work session, and before a context handoff when possible. Include:
- Current objective, acceptance IDs and agreed execution order.
- Last verified branch/commit and important uncommitted work; distinguish committed, pushed, deployed and demonstrated states.
- Completed checks with exact commands/results and evidence paths; avoid rerunning passing checks unless relevant inputs changed or a concern remains.
- Pending work, blockers, deferred scope and the next concrete action.
- Relevant service URLs, startup commands and rollback references, recording when they were last verified.
- Persistent user constraints and authorization boundaries; never infer new approval from a saved note.

Never put passwords, tokens, private keys or credential contents in the handoff. Reference a necessary local credential file by path only. Do not copy full logs, large diffs, browser snapshots or conversation history into it.

Conserve context by using targeted `rg` searches, bounded file reads and focused Git diffs. Batch independent reads, summarize verbose tool output, and expand investigation only when the evidence requires it. Prefer durable file references over repeating lengthy explanations. Token savings must not replace required implementation, meaningful tests, live demonstrations or acceptance evidence.
