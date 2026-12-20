# Forensic reporting Phase 3

## Audit and acceptance

- [ ] Complete reusable evidence analysis and verify the 56-event authentication sequence against source records. Current report summaries classify first-line descriptions, group by source, preserve evidence references, and expressly leave causality and analyst validation undetermined. They are preliminary and have not been qualified against the expected sequence.
- [ ] Implement and verify evidence-linked account, process, session, and temporal correlation and burst detection. Existing correlation rules are detection infrastructure and do not constitute investigation-specific correlation results.
- [ ] Complete original native evidence collection and configurable preservation. Legacy records lack metadata because the former Windows collector did not forward its parsed native IDs through retained labels. The updated collector was validated for one fresh event under FR-02c. Historical source authenticity and unavailable original XML remain undetermined.
- [ ] Add configurable scope expansion with retained revision history. Existing investigation storage updates a single record with optimistic revision checks and cannot reconstruct prior snapshots from the investigation document alone.
- [ ] Complete structured evidence export, assurance coverage, and dense index with clickable evidence links and page numbers. Current PDF assurance counts are an initial presentation of saved and verified XML artifacts.
- [ ] Validate improved collector status, stale inventory, risk, and recommendations across report types.
- [ ] Generate and visually inspect each page of all three reports, verify matching snapshot records and custody, run focused tests and tenant/review authorization checks, and demonstrate results live. Same-snapshot 2be76e86 exports were downloaded locally as `tmp/local/server-forensics/phase3-{executive,soc,full}.pdf`, with 3, 14, and 53 pages respectively. Automated PDF stream inspection found 84 evidence records in each, preliminary observations, and assurance labels. This is interim evidence, not final acceptance.
