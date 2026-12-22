# Stage 6 shadow pilot (M5)

READY — NOT YET ACTIVE
Status: **READY — NOT YET ACTIVE.** D2 is decided (2026-12-22): the adopter is
AlgoVoi internal shadow pilot, with Chris Hopley named as adopter and operator
contact in `deploy/pilot/scope-2026-12-22-algovoi.md`. Activation is still
pending the day-0 environment, the passed pre-start fence checklist and the
recorded owner activation decision; no pilot operations have started and
nothing here is evidence of operation.

## Purpose

Run the production profile in shadow mode, with no externally valid issuance
artefacts, to gather measured availability, refusal, anchor/witness and
recovery data before any later decision.

## Scope boundary

Only what the signed scope lists (`deploy/pilot/scope.template.md`): the named
adopter's agreed pilot environment, test inputs only, no customer or personal
data.

## Hard fence

- No Stage 4 live issuance.
- No external issuance artefact.
- No public production claim.
- No adopter key custody transfer without a separate recorded decision.
- Witness and broker operationally separate, with separate credentials and
  backups; audit continuity and restore evidence maintained.

Checked through `deploy/pilot/fence-checklist.md`. Red Team findings are not
waived because the pilot is live.

## Prerequisites

1. D2 decided and scope signed.
2. Previously reported Stage 0-5 code findings remediated and re-reviewed.
3. A Stage 5 artefact that has passed its audit.
4. Owner activation decision.

## Evidence room

A store of daily logs, the incident log (kept even if empty), drill records,
fence checklists and reviews, indexed by the evidence manifest. It holds no
secrets, key material or personal data.

## Planned 30-day timeline

- Day 0: setup, baseline verification, first backup.
- Days 1-30: daily checks; weekly fence re-check, probes and review.
- Within the period: one rotation, one restore, one incident or drill review.
- Closeout: final checks, report, owner review, Red Team final review.

The 30-day uptime figure is a target, to be measured and not assumed.

## Rotation, restore and incident requirements

Each must be recorded with times, verification output and recovery time, using
`deploy/pilot/templates/drill-record.template.md` or the incident log.
Procedures are in `deploy/pilot/runbook.md`.

## Exit gate

A completed pilot report with measured figures and recorded incidents; owner
review; Red Team final review; no external issuance artefact.

## Non-claims

This is not live issuance, not externally audited, and not a public production
claim. See `PRODUCTION-NON-CLAIMS.md`.
