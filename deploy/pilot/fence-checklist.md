# Hard-fence checklist

**State: DRAFT - NOT ACTIVE.** Complete a copy per run. Record a result
(`pass`, `fail`, `not checked`) and an evidence reference for each item. Any
`fail` or unverifiable item triggers the stop condition shown and the runbook
stop procedure. Run before day 0, weekly, and at closeout.

| # | Item | Evidence to record | Stop condition if violated | Result | Evidence ref |
| --- | --- | --- | --- | --- | --- |
| 1 | No Stage 4 live issuance | Configuration review and issuance counters showing none | Any live issuance observed or enabled | `<result>` | `<ref>` |
| 2 | No external issuance; no externally valid artefact | Output inventory showing only shadow artefacts | Any externally valid artefact exists | `<result>` | `<ref>` |
| 3 | No public production claim | Review of public text, site and messages for `<period>` | Any claim made | `<result>` | `<ref>` |
| 4 | No adopter key custody transfer | Custody statement confirming adopter keys remain with adopter | Any transfer without separate recorded decision | `<result>` | `<ref>` |
| 5 | Witness and broker operationally separate | Description of separate hosts, accounts and operators | Shared operator, host or account | `<result>` | `<ref>` |
| 6 | Separate credentials | Credential inventory (identifiers only, never values) | Credential reused across roles | `<result>` | `<ref>` |
| 7 | Separate backups | Backup inventory per role | Shared backup location or key | `<result>` | `<ref>` |
| 8 | Audit continuity | Audit chain verification output across the period | Gap, fork or unverifiable chain | `<result>` | `<ref>` |
| 9 | Restore evidence | Restore drill record with verification output | Restore untested by the closeout date or failing | `<result>` | `<ref>` |
| 10 | No customer or personal data in scope | Input inventory | Such data present | `<result>` | `<ref>` |
| 11 | Scope signed and unchanged | Signed scope and amendment list | Unsigned or unrecorded change | `<result>` | `<ref>` |

Checked by: `<name>` on `<date>`. Reviewed by: `<name>` on `<date>`.
