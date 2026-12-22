# Shadow pilot scope — AlgoVoi internal pilot

**State: SIGNED — ACTIVATION PENDING.** Scope signed 2026-12-22; the pilot is
not active until the pre-start fence checklist passes and the owner
activation record is completed.

## 1. Parties

| Role | Name | Contact |
| --- | --- | --- |
| Adopter (D2) | AlgoVoi (Chris Hopley) | chris@algovoi.co.uk |
| Adopter operator contact | Chris Hopley | chris@algovoi.co.uk |
| Builder operator | Chris Hopley | chris@algovoi.co.uk |
| Owner reviewer | Chris Hopley | chris@algovoi.co.uk |
| Red Team contact | Internal Red Team (via owner) | chris@algovoi.co.uk |

## 2. Dates

- Planned start: 2026-12-23
- Planned end (30 days after start): 2027-01-22
- Uptime target: 30 days (measured figure to be recorded, not assumed)
- Review dates: 2026-12-30, 2027-01-06, 2027-01-13, 2027-01-20

## 3. Environment and assets

- Pilot environment identifier: `algovoi-internal-shadow-2026-12` (to be
  provisioned and recorded at day 0)
- Assets in scope: production profile validation (`bubble-production-check`),
  broker/audit/witness reference services, ceremony and rotation reference
  paths, and the `algovoi-bubble-production` 0.1.0 Stage 5 artefact
- Witness/broker separation arrangement: declared separate hosts, accounts and
  operators, to be recorded in the day-0 fence checklist; not yet provisioned
  or checked
- Credential and backup separation arrangement: separate role credentials and
  backups, identifiers only in the evidence room; not yet provisioned or
  checked
- Source revision and Stage 5 artefact identifier: Bubble core `84a9320`;
  `algovoi-bubble-production` 0.1.0 wheel sha256
  `169ec957bcb530b6aa75a9f07caca2046232ab8dc1907ea9121b26a8f4325c2c`

## 4. Allowed operations

- Running the production profile in shadow mode.
- Recording availability, refusals, anchor and witness events and recovery times.
- One planned key rotation, one planned restore, and one incident or drill review.
- Evidence capture to the evidence room.
- Red Team adversarial probes agreed in writing.

## 5. Forbidden operations and hard fence

- Stage 4 live issuance.
- Any external issuance or externally valid issuance artefact.
- Any public production claim.
- Any transfer of adopter key custody without a separate recorded decision.
- Use of real customer data (see section 7).
- Changing scope, dates or assets during the pilot without a signed amendment.

## 6. Stop conditions

Stop immediately and record an incident if any of these occur:

- Any hard-fence item is violated or cannot be verified.
- An externally valid issuance artefact is observed.
- Key material leaves its agreed custody boundary.
- Audit continuity is broken or cannot be shown.
- Witness and broker lose operational separation.
- An unresolved Red Team finding of severity `high` or higher.
- The named contacts cannot be reached within `24 hours`.
- Other: any live issuance or customer-data exposure.

## 7. Data and customer restrictions

- No customer data, personal data or production secrets enter the pilot.
- Test inputs only: synthetic test inputs generated for the pilot.
- Retention of pilot records: 90 days after closeout, per
  `../../docs/RETENTION.md`.

## 8. Custody

No adopter key custody transfers under this scope. Any change requires a
separate written decision signed by Chris Hopley, recorded before the change.

## 9. Evidence and review

- Evidence room location: `deploy/pilot/evidence/` (repository path; no
  secrets, key material or personal data)
- Incident log: created at day 0, retained even if empty.
- Review arrangements: weekly review, owner review at closeout, Red Team final
  review. Findings are not waived because the pilot is live.

## 10. Sign-off

| Role | Name | Date | Signature |
| --- | --- | --- | --- |
| Adopter | Chris Hopley | 2026-12-22 | Chris Hopley (owner acceptance recorded in session) |
| Builder | Chris Hopley | 2026-12-22 | Chris Hopley (owner acceptance recorded in session) |
| Owner | Chris Hopley | 2026-12-22 | Chris Hopley (owner acceptance recorded in session) |
| Red Team (acknowledged) | Internal Red Team | 2026-12-22 | Via owner |
