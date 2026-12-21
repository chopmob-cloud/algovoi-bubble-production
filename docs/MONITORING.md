# Monitoring contract (Stage 4)

`src/production_metrics.py` defines the bounded metric allowlist and exposes a
secret-free Prometheus text renderer. `deploy/reference/monitoring/alerts.yml`
gives the alert rules for the required signals:

- `broker_refusals_total{reason=...}`
- `broker_rate_limit_hits_total`
- `anchor_failures_total`
- `witness_conflicts_total`
- `audit_chain_failures_total`
- `ceremony_latency_seconds`
- `audit_backlog_records`
- `clock_skew_seconds`

Labels are bounded to `reason`; do not add caller identities, payloads, nonces,
keys or provider credentials. A lost scrape target, missing alert route or
disabled rule is an incident. The exporter must be bound to a management
interface or Unix socket and must not be exposed on the witness/public port.

Wired into the broker, witness and audit runtime so far: broker refusals,
rate-limit hits and `clock_skew_seconds` (`BrokerEngine`), witness
conflicts/rollbacks (`Witness`), and audit anchor/chain verification failures
(`AuditLog`). `CeremonyCoordinator` records `ceremony_latency_seconds`; the one-shot
`ceremony_launcher` entrypoint constructs it with `ProductionMetrics` and can
write the rendered snapshot atomically to `--metrics-snapshot` for the node
textfile collector. The broker and witness launchers
start the optional read-only exporter on `BUBBLE_BROKER_METRICS_HOST/PORT` and
`BUBBLE_WITNESS_METRICS_HOST/PORT` and stop it on listener shutdown.

Stage 4 still requires wiring `audit_backlog_records`, an operator bootstrap, a
live scrape check and drill evidence.
