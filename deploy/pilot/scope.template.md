# Shadow pilot scope

**State: DRAFT - NOT ACTIVE**

Copy this template, fill every placeholder, and sign before any activation. An
unfilled or unsigned scope means the pilot must not run.

## 1. Parties

| Role | Name | Contact |
| --- | --- | --- |
| Adopter (D2) | `<adopter-name>` | `<adopter-contact>` |
| Adopter operator contact | `<operator-name>` | `<operator-contact>` |
| Builder operator | `<builder-operator-name>` | `<builder-contact>` |
| Owner reviewer | `<owner-name>` | `<owner-contact>` |
| Red Team contact | `<red-team-contact>` | `<red-team-contact-details>` |

## 2. Dates

- Planned start: `<start-date>`
- Planned end (30 days after start): `<end-date>`
- Uptime target: 30 days (measured figure to be recorded, not assumed)
- Review dates: `<weekly-review-dates>`

## 3. Environment and assets

- Pilot environment identifier: `<environment-id>`
- Assets in scope: `<asset-list>`
- Witness/broker separation arrangement: `<separation-description>`
- Credential and backup separation arrangement: `<separation-description>`
- Source revision and Stage 5 artefact identifier: `<revision>`, `<artefact-id>`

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
- An unresolved Red Team finding of severity `<stop-severity>` or higher.
- The named contacts cannot be reached within `<response-time>`.
- Other: `<additional-stop-conditions>`

## 7. Data and customer restrictions

- No customer data, personal data or production secrets enter the pilot.
- Test inputs only: `<test-data-description>`.
- Retention of pilot records: `<retention-period>`, per `../../docs/RETENTION.md`.

## 8. Custody

No adopter key custody transfers under this scope. Any change requires a
separate written decision signed by `<decision-owner>`, recorded before the
change.

## 9. Evidence and review

- Evidence room location: `<evidence-room-reference>`
- Incident log: created at day 0, retained even if empty.
- Review arrangements: weekly review, owner review at closeout, Red Team final
  review. Findings are not waived because the pilot is live.

## 10. Sign-off

| Role | Name | Date | Signature |
| --- | --- | --- | --- |
| Adopter | `<name>` | `<date>` | `<signature>` |
| Builder | `<name>` | `<date>` | `<signature>` |
| Owner | `<name>` | `<date>` | `<signature>` |
| Red Team (acknowledged) | `<name>` | `<date>` | `<signature>` |
