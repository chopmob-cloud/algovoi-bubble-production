# Shadow pilot runbook

**State: DRAFT - NOT ACTIVE.** This describes planned procedures. Nothing here
has been performed. Do not use until the preconditions in `README.md` are
recorded as met. It complements `../../docs/OPERATIONS-RUNBOOK.md`.

## 1. Pre-start checklist

- [ ] D2 decided; adopter and operator contact named in the signed scope.
- [ ] Prior Stage 0-5 findings remediated and re-reviewed.
- [ ] Stage 5 artefact identified and audited.
- [ ] Scope signed; planned dates recorded.
- [ ] Fence checklist passed (`fence-checklist.md`).
- [ ] Evidence room created; evidence manifest initialised.
- [ ] Incident log created (kept even if empty).
- [ ] Owner activation decision recorded.

## 2. Day-0 setup

1. Record the source revision and artefact identifier.
2. Confirm shadow mode and that live issuance is disabled.
3. Confirm separate witness/broker, credentials and backups.
4. Take the baseline audit-chain verification and first backup; store in the
   evidence room.
5. Open the first daily log and the incident log.

## 3. Daily checks

Record in a daily log from `templates/daily-log.template.md`:

- Service availability and any outage window.
- Refusals (count and reason categories).
- Anchor and witness events.
- Alerts raised and their handling.
- Confirmation that no externally valid artefact was produced.
- Any incident (open an entry in the incident log).

## 4. Weekly checks

- Re-run the fence checklist.
- Verify audit continuity and backup freshness.
- Review the incident log and open Red Team findings.
- Agree Red Team probes for the coming week; record outcomes.
- Update the evidence manifest.

## 5. Rotation drill (one required)

Plan the date in advance. Record in `templates/drill-record.template.md`: start
and end times, steps taken, verification outputs, recovery time and result.
Custody boundaries must not change.

## 6. Restore drill (one required)

Restore from a backup into an isolated target, verify audit continuity and
state, and record times and results. Failure is recorded as an incident.

## 7. Incident or drill review (one required)

Review one real incident or one planned drill: timeline, cause, response,
recovery time, follow-ups with owners. Record in the drill record or incident
log.

## 8. Evidence capture

Store each artefact in the evidence room and add it to the manifest with
identifier, description, date captured, capturer and digest. Do not store
secrets, key material or personal data. Use relative references only.

## 9. Metrics and event tracking

Track from recorded data only: availability (against the 30-day target),
refusals, anchor events, witness events and recovery times (rotation, restore,
incidents). Missing data is reported as `not measured`.

## 10. Escalation and stop procedure

1. Anyone may call a stop on observing a stop condition from the scope or fence
   checklist.
2. Halt pilot operation; preserve state and logs; do not delete anything.
3. Open an incident entry and notify the named contacts and owner.
4. Do not resume without a recorded owner decision.
5. Red Team findings are not waived because the pilot is live.

## 11. 30-day closeout

- Final fence checklist and audit-continuity verification.
- Confirm the rotation drill, restore drill and incident/drill review are done.
- Confirm no external issuance artefact exists.
- Close the incident log (kept even if empty).
- Compile the pilot report from `templates/pilot-report.template.md`.
- Owner review, then Red Team final review.

## 12. Inputs to the pilot report

Daily logs, incident log, drill records, fence checklist results, evidence
manifest, measured availability, refusal, anchor/witness and recovery-time
figures, and review records.
