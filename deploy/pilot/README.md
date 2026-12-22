# Stage 6 shadow pilot scaffolding (M5)

Status: **DRAFT - NOT ACTIVE.** This directory holds written scaffolding and
templates only. No pilot has started, no adopter has been named, and nothing
here is evidence that any pilot step has been performed, measured or audited.
It contains no executable code.

## Purpose

Stage 6 plans a private shadow pilot of the production profile: the system runs
in shadow mode for a planned 30 days with **no externally valid issuance
artefacts**. See `../../docs/SHADOW-PILOT.md` for the architecture and operator
summary.

## Contents

| File | Use |
| --- | --- |
| `scope.template.md` | Written scope; must be completed and signed before activation. |
| `fence-checklist.md` | Verifiable hard-fence checks, each with evidence and a stop condition. |
| `runbook.md` | Pre-start, day-0, daily, weekly, drill, escalation and closeout procedures. |
| `templates/daily-log.template.md` | One copy per day of the pilot. |
| `templates/incident-log.template.md` | Incident log; kept even if empty. |
| `templates/drill-record.template.md` | One copy per rotation, restore or incident drill. |
| `templates/evidence-manifest.template.json` | Index of evidence-room items. |
| `templates/pilot-report.template.md` | Exit-gate report, filled only from recorded data. |

## How the templates fit together

1. Complete `scope.template.md` (a copy, outside the template) and sign it.
2. Walk `fence-checklist.md` before day 0, then repeat it at the intervals the
   runbook sets.
3. Follow `runbook.md`. Each day produces a daily log; each incident an entry in
   the incident log; each drill a drill record.
4. Every artefact referred to is listed in the evidence manifest.
5. At closeout, the pilot report is compiled solely from those records.

Templates use placeholders such as `<adopter-name>` and `<date>`. Never invent
values. Where a figure was not measured, write `not measured`.

## Hard fence

- No Stage 4 live issuance.
- No external issuance; no externally valid issuance artefact is produced.
- No public production claim.
- No transfer of adopter key custody without a separate, recorded decision.

Red Team findings are not waived because the pilot is live.

## Activation preconditions (all required, none currently met)

- **D2 decided:** a named shadow-pilot adopter and written scope. D2 is
  currently undecided.
- Previously reported Stage 0-5 code findings remediated and re-reviewed. This
  scaffolding does not fix them.
- A Stage 5 artefact exists and has passed its audit.
- Scope signed, fence checklist passed, evidence room and incident log created.
- A separate recorded activation decision by the owner.

Until all are recorded, do not start, and do not describe the pilot as started.
