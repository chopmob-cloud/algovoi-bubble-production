# SPDX-License-Identifier: Apache-2.0
"""Mutation check for the production overlays.

Mutates one source expression at a time, runs the named test, requires an
actual test failure (not a collection/usage error), and restores the original
bytes in a finally block with a SHA-256 equality check. Writes a log under
evidence/. This is a local verification aid, not an independent review.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]

MUTATIONS = [
    {
        "id": "germline-skip-signature",
        "file": "src/germline_soma.py",
        "old": "    if not verify_signed_statement(\n        approval,",
        "new": "    if False and not verify_signed_statement(\n        approval,",
        "test": "tests/test_germline_soma.py::test_substituted_new_root_and_wrong_germline_key_are_refused",
    },
    {
        "id": "germline-skip-old-commitment",
        "file": "src/germline_soma.py",
        "old": "        if payload.get(\"old_commitment\") != soma.commitment:",
        "new": "        if False:",
        "test": "tests/test_germline_soma.py::test_replayed_or_cross_soma_approval_is_refused",
    },
    {
        "id": "germline-skip-veto-action-binding",
        "file": "src/germline_soma.py",
        "old": "                or action_digest != expected_action_digest",
        "new": "                or False",
        "test": "tests/test_germline_soma.py::test_germline_veto_is_bound_to_action_era_and_cannot_authorize_rotation",
    },
    {
        "id": "common-skip-suite-check",
        "file": "src/production_common.py",
        "old": "        if statement[\"suite_id\"] != expected_suite:",
        "new": "        if False:",
        "test": "tests/test_germline_soma.py::test_substituted_new_root_and_wrong_germline_key_are_refused",
    },
    {
        "id": "common-skip-statement-era-check",
        "file": "src/production_common.py",
        "old": "            or statement[\"era\"] != expected_era",
        "new": "            or False",
        "test": "tests/test_germline_soma.py::test_substituted_new_root_and_wrong_germline_key_are_refused",
    },
    {
        "id": "quorum-skip-phase-check",
        "file": "src/amphibious_quorum.py",
        "old": "        if phase not in phases:",
        "new": "        if False:",
        "test": "tests/test_amphibious_quorum.py::test_two_phases_and_distinct_domains_required",
    },
    {
        "id": "quorum-skip-domain-threshold",
        "file": "src/amphibious_quorum.py",
        "old": "    if len(domains) < need_domains:",
        "new": "    if False:",
        "test": "tests/test_amphibious_quorum.py::test_same_domain_approvals_do_not_satisfy_domain_threshold",
    },
    {
        "id": "foam-skip-coarsening-limit",
        "file": "src/amphibious_quorum.py",
        "old": "    if max_weight > max_domain_weight:",
        "new": "    if False:",
        "test": "tests/test_amphibious_quorum.py::test_foam_margin_balanced_spread_passes_and_coarsening_is_refused",
    },
    {
        "id": "foam-skip-total-finite",
        "file": "src/amphibious_quorum.py",
        "old": "    if not math.isfinite(total):",
        "new": "    if False:",
        "test": "tests/test_amphibious_quorum.py::test_foam_margin_rejects_overflow_and_unrepresentable_numbers",
    },
    {
        "id": "foam-skip-overflow-number-guard",
        "file": "src/amphibious_quorum.py",
        "old": "    except (OverflowError, ValueError):\n        return False",
        "new": "    except (ValueError,):\n        return False",
        "test": "tests/test_amphibious_quorum.py::test_foam_margin_rejects_overflow_and_unrepresentable_numbers",
    },
    {
        "id": "quorum-skip-duplicate-public-key",
        "file": "src/amphibious_quorum.py",
        "old": "        if public_id in seen_public:",
        "new": "        if False:",
        "test": "tests/test_amphibious_quorum.py::test_registry_rejects_duplicate_public_key_across_domains",
    },
    {
        "id": "surfacing-skip-duplicate-public-key",
        "file": "src/surfacing.py",
        "old": "            if public_id in public_keys:",
        "new": "            if False:",
        "test": "tests/test_surfacing.py::test_registry_rejects_duplicate_public_key_across_domains",
    },
    {
        "id": "surfacing-skip-burst-builder-reason",
        "file": "src/surfacing.py",
        "old": "    if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_REASON_LEN:",
        "new": "    if not isinstance(reason, str):",
        "test": "tests/test_surfacing.py::test_burst_receipt_is_signed_and_rejects_tamper_wrong_era_and_wrong_custodian",
    },
    {
        "id": "surfacing-skip-counter-monotonicity",
        "file": "src/surfacing.py",
        "old": "        if last is not None and counter <= last:",
        "new": "        if False:",
        "test": "tests/test_surfacing.py::test_wrong_era_commitment_domain_or_replayed_counter_is_refused",
    },
    {
        "id": "surfacing-skip-anchor-digest",
        "file": "src/surfacing.py",
        "old": "            if receipt.get(\"digest\") != digest:",
        "new": "            if False:",
        "test": "tests/test_surfacing.py::test_anchor_is_required_and_checked_before_state_is_recorded",
    },
    {
        "id": "surfacing-skip-burst-reason",
        "file": "src/surfacing.py",
        "old": "            or not reason.strip()",
        "new": "            or False",
        "test": "tests/test_surfacing.py::test_burst_receipt_is_signed_and_rejects_tamper_wrong_era_and_wrong_custodian",
    },
]


def _pp_mut(mutant_id: str, old: str, new: str, test: str) -> dict[str, str]:
    return {
        "id": mutant_id,
        "file": "src/production_profile.py",
        "old": old,
        "new": new,
        "test": "tests/test_production_profile.py::" + test,
    }


MUTATIONS.extend(
    [
        _pp_mut(
            "profile-skip-strict-fields",
            "    if actual != keys:",
            "    if False:",
            "test_unknown_fields_and_bounds_are_refused",
        ),
        _pp_mut(
            "profile-skip-threshold-order",
            "    if k > n:",
            "    if False:",
            "test_unknown_fields_and_bounds_are_refused",
        ),
        _pp_mut(
            "profile-skip-int-bounds",
            "    if not _is_int(value) or value < minimum or (maximum is not None and value > maximum):",
            "    if False:",
            "test_unknown_fields_and_bounds_are_refused",
        ),
        _pp_mut(
            "profile-skip-path-normalization",
            '    if not parts or any(part in {"", ".", ".."} for part in parts):',
            "    if False:",
            "test_private_file_mode_and_project_tree_refusals",
        ),
        _pp_mut(
            "profile-skip-salt-format",
            "    if not isinstance(salt, str) or not _SALT_RE.match(salt):",
            "    if False:",
            "test_unknown_fields_and_bounds_are_refused",
        ),
        _pp_mut(
            "profile-skip-nonce-format",
            "    if not isinstance(nonce, str) or not _NONCE_RE.match(nonce):",
            "    if False:",
            "test_envelope_bounds_and_unique_salts_nonces",
        ),
        _pp_mut(
            "profile-skip-sandbox-provider",
            '        if provider.sandbox_only or "sandbox" in normalized_kind:',
            "        if False:",
            "test_provider_policy_refusals_and_hardware_verifier",
        ),
        _pp_mut(
            "profile-skip-local-broker-provider",
            "        if normalized_kind in {",
            "        if False and normalized_kind in {",
            "test_provider_policy_refusals_and_hardware_verifier",
        ),
        _pp_mut(
            "profile-skip-in-process-provider",
            "        if provider.in_process:",
            "        if False:",
            "test_provider_policy_refusals_and_hardware_verifier",
        ),
        _pp_mut(
            "profile-skip-hardware-without-verifier",
            "            if provider.hardware_verifier is None:",
            "            if False:",
            "test_provider_policy_refusals_and_hardware_verifier",
        ),
        _pp_mut(
            "profile-skip-hardware-verifier-independence",
            "            elif provider.hardware_verifier == provider.id:",
            "            elif False:",
            "test_provider_policy_refusals_and_hardware_verifier",
        ),
        _pp_mut(
            "profile-skip-unsupported-transport",
            '        refusals.add("unsupported_transport")',
            '        refusals.add("supported_transport")',
            "test_broker_transport_authentication_allowlist_and_pin",
        ),
        _pp_mut(
            "profile-skip-broker-endpoint-match",
            "        if not broker.endpoint.startswith(prefix) or len(broker.endpoint) <= len(prefix):",
            "        if False:",
            "test_broker_transport_authentication_allowlist_and_pin",
        ),
        _pp_mut(
            "profile-skip-broker-auth",
            "        if broker.authentication not in AUTH_BY_TRANSPORT[broker.transport]:",
            "        if False:",
            "test_broker_transport_authentication_allowlist_and_pin",
        ),
        _pp_mut(
            "profile-skip-empty-caller-allowlist",
            "    if not broker.caller_allowlist:",
            "    if False:",
            "test_broker_transport_authentication_allowlist_and_pin",
        ),
        _pp_mut(
            "profile-skip-duplicate-caller",
            "        if caller in seen:",
            "        if False:",
            "test_broker_transport_authentication_allowlist_and_pin",
        ),
        _pp_mut(
            "profile-skip-broker-pin",
            "    if not _HEX64_RE.match(broker.pinned_key_fingerprint):",
            "    if False:",
            "test_broker_transport_authentication_allowlist_and_pin",
        ),
        _pp_mut(
            "profile-skip-broker-envelope-limit",
            "    if broker.envelopes_held >= threshold.k:",
            "    if False:",
            "test_broker_transport_authentication_allowlist_and_pin",
        ),
        _pp_mut(
            "profile-skip-broker-unlock-limit",
            "    if broker.unlock_factors_held >= threshold.k:",
            "    if False:",
            "test_broker_transport_authentication_allowlist_and_pin",
        ),
        _pp_mut(
            "profile-skip-share-count",
            "    if len(topology.shares) != threshold.n:",
            "    if False:",
            "test_threshold_share_count_and_min_domains_refusals",
        ),
        _pp_mut(
            "profile-skip-self-alias",
            "        if alias == target:",
            "        if False:",
            "test_alias_collisions_and_chains_are_refused",
        ),
        _pp_mut(
            "profile-skip-chained-alias",
            "        if target in aliases:",
            "        if False:",
            "test_alias_collisions_and_chains_are_refused",
        ),
        _pp_mut(
            "profile-skip-unknown-provider",
            "        if share.provider not in provider_ids:",
            "        if False:",
            "test_unknown_provider_is_refused",
        ),
        _pp_mut(
            "profile-skip-duplicate-salt",
            "        if share.envelope.salt in salts:",
            "        if False:",
            "test_envelope_bounds_and_unique_salts_nonces",
        ),
        _pp_mut(
            "profile-skip-duplicate-nonce",
            "        if share.envelope.nonce in nonces:",
            "        if False:",
            "test_envelope_bounds_and_unique_salts_nonces",
        ),
        _pp_mut(
            "profile-skip-domain-spans-hosts",
            "        if len(hosts) > 1:",
            "        if False:",
            "test_colocation_refusals",
        ),
        _pp_mut(
            "profile-skip-host-shared-domains",
            "        if len(domains) > 1:",
            "        if False:",
            "test_colocation_refusals",
        ),
        _pp_mut(
            "profile-skip-insufficient-domains",
            "    if len(effective_domains) < need_domains:",
            "    if False:",
            "test_alias_folding_can_lower_effective_domains_and_refuse",
        ),
        _pp_mut(
            "profile-skip-insufficient-hosts",
            "    if len(effective_hosts) < need_domains:",
            "    if False:",
            "test_alias_folding_can_lower_effective_domains_and_refuse",
        ),
        _pp_mut(
            "profile-skip-host-envelope-limit",
            "    for host, count in host_envelopes.items():\n        if count >= threshold.k:",
            "    for host, count in host_envelopes.items():\n        if False:",
            "test_colocation_refusals",
        ),
        _pp_mut(
            "profile-skip-host-unlock-limit",
            "    for host, unlock_ids in host_unlocks.items():\n        if len(unlock_ids) >= threshold.k:",
            "    for host, unlock_ids in host_unlocks.items():\n        if False:",
            "test_colocation_refusals",
        ),
        _pp_mut(
            "profile-skip-broker-on-custodian-host",
            "    if broker.host in effective_hosts:",
            "    if False:",
            "test_broker_transport_authentication_allowlist_and_pin",
        ),
        _pp_mut(
            "profile-skip-anchor-on-custodian-host",
            "    if profile.anchor.host in effective_hosts:",
            "    if False:",
            "test_audit_and_anchor_preflight_and_independence",
        ),
        _pp_mut(
            "profile-skip-anchor-on-broker-host",
            "    if profile.anchor.host == broker.host:",
            "    if False:",
            "test_audit_and_anchor_preflight_and_independence",
        ),
        _pp_mut(
            "profile-skip-file-private-mode",
            "        if item.mode not in PRIVATE_FILE_MODES:",
            "        if False:",
            "test_private_file_mode_and_project_tree_refusals",
        ),
        _pp_mut(
            "profile-skip-file-project-tree",
            "        if _is_under(item.path, deployment.project_root):",
            "        if False:",
            "test_private_file_mode_and_project_tree_refusals",
        ),
        _pp_mut(
            "profile-skip-audit-sink",
            "    if not audit.sink:",
            "    if False:",
            "test_audit_and_anchor_preflight_and_independence",
        ),
        _pp_mut(
            "profile-skip-audit-reachable",
            "    if not audit.reachable:",
            "    if False:",
            "test_audit_and_anchor_preflight_and_independence",
        ),
        _pp_mut(
            "profile-skip-audit-append-only",
            "    if not audit.append_only:",
            "    if False:",
            "test_audit_and_anchor_preflight_and_independence",
        ),
        _pp_mut(
            "profile-skip-audit-signed",
            "    if not audit.signed:",
            "    if False:",
            "test_audit_and_anchor_preflight_and_independence",
        ),
        _pp_mut(
            "profile-skip-anchor-endpoint",
            "    if not anchor.endpoint:",
            "    if False:",
            "test_audit_and_anchor_preflight_and_independence",
        ),
        _pp_mut(
            "profile-skip-anchor-reachable",
            "    if not anchor.reachable:",
            "    if False:",
            "test_audit_and_anchor_preflight_and_independence",
        ),
        _pp_mut(
            "profile-skip-anchor-independent",
            "    if not anchor.independent_host:",
            "    if False:",
            "test_audit_and_anchor_preflight_and_independence",
        ),
        _pp_mut(
            "profile-skip-anchor-key",
            "    if not anchor.key_id:",
            "    if False:",
            "test_audit_and_anchor_preflight_and_independence",
        ),
        _pp_mut(
            "profile-skip-min-domains-floor",
            "    if threshold.min_domains < threshold.k:",
            "    if False:",
            "test_threshold_share_count_and_min_domains_refusals",
        ),
        _pp_mut(
            "profile-skip-diagnostic-refusal",
            "    if parsed_deployment.mode == DIAGNOSTIC_MODE:",
            "    if False:",
            "test_deployment_mode_and_platform_and_diagnostic_never_passes",
        ),
        _pp_mut(
            "profile-skip-broker-endpoint-validity-unix",
            '        elif broker.transport == "unix" and not rest.startswith("/"):',
            "        elif False:",
            "test_endpoint_schemes_and_local_broker_variants_are_restricted",
        ),
        _pp_mut(
            "profile-skip-broker-endpoint-validity-tls",
            '        elif broker.transport == "tls" and not rest.strip("/"):',
            "        elif False:",
            "test_endpoint_schemes_and_local_broker_variants_are_restricted",
        ),
        _pp_mut(
            "profile-skip-audit-sink-scheme",
            '    elif not audit.sink.startswith(("https://", "tls://", "unix://")):',
            "    elif False:",
            "test_endpoint_schemes_and_local_broker_variants_are_restricted",
        ),
        _pp_mut(
            "profile-skip-anchor-endpoint-scheme",
            '    elif not anchor.endpoint.startswith(("tls://", "https://")):',
            "    elif False:",
            "test_endpoint_schemes_and_local_broker_variants_are_restricted",
        ),
        _pp_mut(
            "profile-skip-platform-check",
            '    if parsed_deployment.platform != "linux":',
            "    if False:",
            "test_deployment_mode_and_platform_and_diagnostic_never_passes",
        ),
    ]
)


def _flow_mut(mutant_id: str, old: str, new: str, test: str) -> dict[str, str]:
    return {
        "id": mutant_id,
        "file": "src/era_production_flow.py",
        "old": old,
        "new": new,
        "test": "tests/test_era_production_flow.py::" + test,
    }


MUTATIONS.extend(
    [
        _flow_mut(
            "flow-skip-profile-gate",
            "    if not profile_report.ok:",
            "    if False:",
            "test_era_flow_refuses_unready_profile_and_asserts_report",
        ),
        _flow_mut(
            "flow-skip-phase-floor",
            "    if parsed.threshold.k < 2 or parsed.threshold.n < 2:",
            "    if False:",
            "test_era_flow_refuses_single_share_phase_model",
        ),
        _flow_mut(
            "flow-skip-era-max",
            '    if era > BL.MAX_EPOCH:\n        raise EraFlowError("era exceeds supported maximum")',
            '    if False:\n        raise EraFlowError("era exceeds supported maximum")',
            "test_era_flow_refuses_era_above_bubble_limit",
        ),
        _flow_mut(
            "flow-skip-action-quorum",
            '        if not (quorum_ok and phases_bind):\n            raise EraFlowError("action quorum refused")',
            '        if False:\n            raise EraFlowError("action quorum refused")',
            "test_era_flow_fails_closed_when_quorum_refused",
        ),
        _flow_mut(
            "flow-skip-rotation-quorum",
            '        if not (rotation_quorum_ok and rotation_phases_bind):\n            raise EraFlowError("rotation quorum refused")',
            '        if False:\n            raise EraFlowError("rotation quorum refused")',
            "test_era_flow_fails_closed_when_quorum_refused",
        ),
    ]
)

MUTATIONS.extend(
    [
        {
            "id": "quorum-skip-mapping-type",
            "file": "src/amphibious_quorum.py",
            "old": "        for key, value in items:\n            if not isinstance(value, Approver):",
            "new": "        for key, value in items:\n            if False:",
            "test": "tests/test_amphibious_quorum.py::test_malformed_registry_mapping_values_return_malformed_registry",
        },
        {
            "id": "surfacing-skip-mapping-type",
            "file": "src/surfacing.py",
            "old": "            for key, value in items:\n                if not isinstance(value, Custodian):",
            "new": "            for key, value in items:\n                if False:",
            "test": "tests/test_surfacing.py::test_malformed_registry_mapping_values_raise_surfacing_error",
        },
        _pp_mut(
            "profile-skip-mode-type",
            "    if not isinstance(mode, str) or mode not in DEPLOYMENT_MODES:",
            "    if mode not in DEPLOYMENT_MODES:",
            "test_provider_concentration_and_malformed_mode_are_refused",
        ),
        _pp_mut(
            "profile-skip-provider-envelope-limit",
            "    for provider, count in provider_envelopes.items():\n        if count >= threshold.k:",
            "    for provider, count in provider_envelopes.items():\n        if False:",
            "test_provider_concentration_and_malformed_mode_are_refused",
        ),
        _pp_mut(
            "profile-skip-provider-unlock-limit",
            "    for provider, unlock_ids in provider_unlocks.items():\n        if len(unlock_ids) >= threshold.k:",
            "    for provider, unlock_ids in provider_unlocks.items():\n        if False:",
            "test_provider_concentration_and_malformed_mode_are_refused",
        ),
        _pp_mut(
            "profile-skip-anchor-key-token",
            "    if key_id and not _TOKEN_RE.match(key_id):",
            "    if False:",
            "test_anchor_key_and_endpoint_shapes_are_validated",
        ),
        _pp_mut(
            "profile-skip-audit-endpoint-shape",
            '    elif not _secure_endpoint_valid(audit.sink, ("https", "tls", "unix")):',
            "    elif False:",
            "test_anchor_key_and_endpoint_shapes_are_validated",
        ),
        _pp_mut(
            "profile-skip-anchor-endpoint-shape",
            '    elif not _secure_endpoint_valid(anchor.endpoint, ("tls", "https")):',
            "    elif False:",
            "test_anchor_key_and_endpoint_shapes_are_validated",
        ),
    ]
)


MUTATIONS.extend(
    [
        {
            "id": "audit-skip-anchor-receipt-digest",
            "file": "src/audit_log.py",
            "old": '        if receipt.get("digest") != digest:',
            "new": "        if False:",
            "test": "tests/test_audit_log.py::test_audit_shape_checks_precede_permissive_verifier",
        },
        {
            "id": "audit-skip-anchor-callback",
            "file": "src/audit_log.py",
            "old": "                receipt = self._anchor(self._stream_id, sequence, digest)",
            "new": '                receipt = {"anchor_id": "x", "stream_id": self._stream_id, "sequence": sequence, "digest": digest}',
            "test": "tests/test_audit_log.py::test_audit_anchor_failure_rolls_back_and_does_not_advance_head",
        },
        {
            "id": "audit-skip-record-type-validation",
            "file": "src/audit_log.py",
            "old": '        if not isinstance(record_type, str) or not _RECORD_TYPE_RE.match(record_type):',
            "new": "        if False:",
            "test": "tests/test_audit_log.py::test_audit_rejects_malformed_records_and_missing_anchor",
        },
        {
            "id": "audit-skip-missing-anchor",
            "file": "src/audit_log.py",
            "old": "        if not callable(anchor):",
            "new": "        if False:",
            "test": "tests/test_audit_log.py::test_audit_rejects_malformed_records_and_missing_anchor",
        },
        {
            "id": "audit-skip-anchor-verification-key",
            "file": "src/audit_log.py",
            "old": '            raise AuditAnchorError("anchor receipt verification key is unavailable")',
            "new": "            verified = True",
            "test": "tests/test_audit_log.py::test_audit_rejects_unsigned_forged_anchor_receipt_and_rolls_back",
        },
        {
            "id": "audit-skip-anchor-signature",
            "file": "src/audit_log.py",
            "old": '        if not verified:\n            raise AuditAnchorError("anchor receipt signature is invalid")',
            "new": "        if False:\n            pass",
            "test": "tests/test_audit_log.py::test_audit_explicit_anchor_public_verifies_witness_receipt",
        },
        {
            "id": "audit-skip-file-mode",
            "file": "src/audit_log.py",
            "old": "                    os.chmod(self._path, 0o600)",
            "new": "                    pass",
            "test": "tests/test_audit_log.py::test_audit_chmods_log_file_to_0600",
        },
        {
            "id": "witness-skip-host-separation",
            "file": "src/witness.py",
            "old": "        if _host_key(host) == _host_key(broker_host):",
            "new": "        if False:",
            "test": "tests/test_witness.py::test_witness_requires_separate_host_and_persists_heads",
        },
        {
            "id": "witness-skip-host-casefold",
            "file": "src/witness.py",
            "old": '    return value.rstrip(".").casefold()',
            "new": "    return value",
            "test": "tests/test_witness.py::test_witness_requires_separate_host_and_persists_heads",
        },
        {
            "id": "witness-skip-stale-reload",
            "file": "src/witness.py",
            "old": "            with _file_lock(self._path):\n                self._state = self._load()\n                streams = self._state[\"streams\"]",
            "new": "            with _file_lock(self._path):\n                streams = self._state[\"streams\"]",
            "test": "tests/test_witness.py::test_stale_witness_instance_reloads_and_cannot_overwrite_head",
        },
        {
            "id": "witness-skip-sequence-gap",
            "file": "src/witness.py",
            "old": "                if sequence != current_sequence + 1:",
            "new": "                if False:",
            "test": "tests/test_witness.py::test_witness_refuses_rollback_gap_conflict_and_receipt_tamper",
        },
        {
            "id": "witness-skip-conflict",
            "file": "src/witness.py",
            "old": '                    raise WitnessConflictError("witness head conflict at sequence")',
            "new": "                    return copy.deepcopy(current[\"receipt\"])",
            "test": "tests/test_witness.py::test_witness_refuses_rollback_gap_conflict_and_receipt_tamper",
        },
        {
            "id": "witness-skip-receipt-digest-binding",
            "file": "src/witness.py",
            "old": '            and payload["digest"] == receipt["digest"]',
            "new": "            and True",
            "test": "tests/test_witness.py::test_witness_refuses_rollback_gap_conflict_and_receipt_tamper",
        },
        {
            "id": "broker-skip-unknown-caller",
            "file": "src/broker_service.py",
            "old": "        if policy is None:",
            "new": "        if False:",
            "test": "tests/test_broker_service.py::test_auth_and_policy_refusals_fail_closed_and_are_audited",
        },
        {
            "id": "broker-skip-request-signature",
            "file": "src/broker_service.py",
            "old": "        if not verify_signed_statement(\n            request, policy.public_key, expected_era=0\n        ):",
            "new": "        if False:",
            "test": "tests/test_broker_service.py::test_auth_and_policy_refusals_fail_closed_and_are_audited",
        },
        {
            "id": "broker-skip-operation-policy",
            "file": "src/broker_service.py",
            "old": "        if operation not in policy.operations or operation not in OPERATIONS:",
            "new": "        if False:",
            "test": "tests/test_broker_service.py::test_auth_and_policy_refusals_fail_closed_and_are_audited",
        },
        {
            "id": "broker-skip-algorithm-policy",
            "file": "src/broker_service.py",
            "old": "        if (\n            not isinstance(algorithm, str)\n            or algorithm not in policy.algorithms\n            or algorithm != SIGN_ALGORITHM\n        ):",
            "new": "        if False:",
            "test": "tests/test_broker_service.py::test_auth_and_policy_refusals_fail_closed_and_are_audited",
        },
        {
            "id": "broker-skip-nonce-replay",
            "file": "src/broker_service.py",
            "old": "            if nonce in nonces:",
            "new": "            if False:",
            "test": "tests/test_broker_service.py::test_replay_nonce_and_rate_limit_persist_across_restart",
        },
        {
            "id": "broker-skip-rate-limit",
            "file": "src/broker_service.py",
            "old": "            if len(entries) >= limit:",
            "new": "            if False:",
            "test": "tests/test_broker_service.py::test_replay_nonce_and_rate_limit_persist_across_restart",
        },
        {
            "id": "broker-skip-audit-before-sign",
            "file": "src/broker_service.py",
            "old": "            self._audit.append(\n                record_type=\"sign\",\n                caller=caller_id,\n                operation=operation,\n                key_id=key_id,\n                algorithm=algorithm,\n                request_digest=request_digest,\n                message_digest=message_digest,\n                outcome=\"authorized\",\n            )",
            "new": "            pass",
            "test": "tests/test_broker_service.py::test_audit_or_anchor_failure_blocks_authority",
        },
        {
            "id": "broker-skip-stale-request",
            "file": "src/broker_service.py",
            "old": "        if skew > self._max_clock_skew:",
            "new": "        if False:",
            "test": "tests/test_broker_service.py::test_auth_and_policy_refusals_fail_closed_and_are_audited",
        },
        {
            "id": "broker-skip-body-bound",
            "file": "src/broker_service.py",
            "old": "        if len(body_bytes) > MAX_BODY_BYTES:",
            "new": "        if False:",
            "test": "tests/test_broker_service.py::test_auth_and_policy_refusals_fail_closed_and_are_audited",
        },
        {
            "id": "broker-client-skip-pin",
            "file": "src/broker_client.py",
            "old": "        if key_fingerprint(broker_public) != pinned_fingerprint:",
            "new": "        if False:",
            "test": "tests/test_broker_auth.py::test_client_refuses_wrong_pinned_broker_key_and_bad_response_signature",
        },
        {
            "id": "broker-client-skip-response-signature",
            "file": "src/broker_client.py",
            "old": "        if not verify_signed_statement(\n            response, self._broker_public, expected_era=0\n        ):",
            "new": "        if False:",
            "test": "tests/test_broker_auth.py::test_client_refuses_wrong_pinned_broker_key_and_bad_response_signature",
        },
        {
            "id": "broker-client-skip-request-binding",
            "file": "src/broker_client.py",
            "old": '        if response_payload.get("request_digest") != payload_digest(payload):',
            "new": "        if False:",
            "test": "tests/test_broker_auth.py::test_client_refuses_response_bound_to_another_request",
        },
        {
            "id": "ceremony-skip-action-allowlist",
            "file": "src/ceremony.py",
            "old": "        if not _is_token(action) or action not in self._policy.allowed_actions:",
            "new": "        if not _is_token(action):",
            "test": "tests/test_ceremony.py::test_ceremony_refuses_below_threshold_bad_root_and_root_return_action",
        },
        {
            "id": "ceremony-skip-approval-threshold",
            "file": "src/ceremony.py",
            "old": "        if len(verified) < self._policy.k:",
            "new": "        if False:",
            "test": "tests/test_ceremony.py::test_ceremony_requires_distinct_registered_domains_and_valid_approvals",
        },
        {
            "id": "ceremony-skip-duplicate-domain",
            "file": "src/ceremony.py",
            "old": "            if domain in seen:",
            "new": "            if False:",
            "test": "tests/test_ceremony.py::test_ceremony_requires_distinct_registered_domains_and_valid_approvals",
        },
        {
            "id": "ceremony-skip-stale-request",
            "file": "src/ceremony.py",
            "old": "        if abs(self._clock() - created_at) > self._policy.max_clock_skew:",
            "new": "        if False:",
            "test": "tests/test_ceremony.py::test_ceremony_refuses_duplicate_certificate_nonce_bad_topology_and_stale",
        },
        {
            "id": "ceremony-skip-topology-policy",
            "file": "src/ceremony.py",
            "old": "        if topology.get(\"k\") != self._policy.k or topology.get(\"n\") != self._policy.n:",
            "new": "        if False:",
            "test": "tests/test_ceremony.py::test_ceremony_refuses_duplicate_certificate_nonce_bad_topology_and_stale",
        },
        {
            "id": "ceremony-skip-replay-certificate",
            "file": "src/ceremony.py",
            "old": '            if request["certificate_id"] in certificates:',
            "new": "            if False:",
            "test": "tests/test_ceremony.py::test_ceremony_refuses_duplicate_certificate_nonce_bad_topology_and_stale",
        },
        {
            "id": "ceremony-skip-replay-nonce",
            "file": "src/ceremony.py",
            "old": '            if request["nonce"] in nonces:',
            "new": "            if False:",
            "test": "tests/test_ceremony.py::test_ceremony_refuses_duplicate_certificate_nonce_bad_topology_and_stale",
        },
        {
            "id": "ceremony-worker-skip-root-commitment",
            "file": "src/ceremony_worker.py",
            "old": '        if metadata.get("root_commitment") != root_commitment:',
            "new": "        if False:",
            "test": "tests/test_ceremony.py::test_ceremony_refuses_below_threshold_bad_root_and_root_return_action",
        },
        {
            "id": "rotation-skip-verify-before-finalize",
            "file": "src/rotation.py",
            "old": "            self._check_vetoes(\n                vetoes,\n                owner_authorization=owner_authorization,\n                quorum_authorizations=quorum_authorizations,\n                owner_approval=owner_approval,\n                revocation_quorum=revocation_quorum,\n            )\n            self.verify_reseal()\n            try:",
            "new": "            self._check_vetoes(\n                vetoes,\n                owner_authorization=owner_authorization,\n                quorum_authorizations=quorum_authorizations,\n                owner_approval=owner_approval,\n                revocation_quorum=revocation_quorum,\n            )\n            pass\n            try:",
            "test": "tests/test_rotation.py::test_rotation_refuses_retire_before_finalize_and_tampered_reseal",
        },
        {
            "id": "rotation-skip-routine-veto",
            "file": "src/rotation.py",
            "old": "        if valid_vetoes:\n            raise RotationError(\"rotation vetoed by governance\")",
            "new": "        if False:\n            raise RotationError(\"rotation vetoed by governance\")",
            "test": "tests/test_rotation.py::test_routine_rotation_is_vetoable_and_revocation_needs_owner_and_quorum",
        },
        {
            "id": "rotation-skip-revocation-owner",
            "file": "src/rotation.py",
            "old": "            if owner_authorization is None:",
            "new": "            if False:",
            "test": "tests/test_rotation.py::test_routine_rotation_is_vetoable_and_revocation_needs_owner_and_quorum",
        },
        {
            "id": "rotation-skip-revocation-quorum",
            "file": "src/rotation.py",
            "old": "            if not quorum_authorizations:",
            "new": "            if False:",
            "test": "tests/test_rotation.py::test_routine_rotation_is_vetoable_and_revocation_needs_owner_and_quorum",
        },
        {
            "id": "rotation-skip-revocation-boolean-reject",
            "file": "src/rotation.py",
            "old": "            if owner_approval or revocation_quorum:",
            "new": "            if False:",
            "test": "tests/test_rotation.py::test_routine_rotation_is_vetoable_and_revocation_needs_owner_and_quorum",
        },
        {
            "id": "rotation-skip-revocation-owner-signature",
            "file": "src/rotation.py",
            "old": "        if not verify_signed_statement(statement, public, expected_era=0):\n            return False",
            "new": "        if False:\n            return False",
            "test": "tests/test_rotation.py::test_routine_rotation_is_vetoable_and_revocation_needs_owner_and_quorum",
        },
        {
            "id": "rotation-skip-revocation-threshold",
            "file": "src/rotation.py",
            "old": "        if len(seen) < policy.quorum_threshold:",
            "new": "        if False:",
            "test": "tests/test_rotation.py::test_routine_rotation_is_vetoable_and_revocation_needs_owner_and_quorum",
        },
        {
            "id": "rotation-skip-revocation-duplicate-signer",
            "file": "src/rotation.py",
            "old": "            if signer_id in seen:",
            "new": "            if False:",
            "test": "tests/test_rotation.py::test_routine_rotation_is_vetoable_and_revocation_needs_owner_and_quorum",
        },
        {
            "id": "signer-skip-provider-interface",
            "file": "src/broker_service.py",
            "old": "            if not isinstance(signer, SignerProvider):\n                raise BrokerPolicyError(\"signer must implement SignerProvider\")",
            "new": "            if False:\n                raise BrokerPolicyError(\"signer must implement SignerProvider\")",
            "test": "tests/test_signer_adapter.py::test_broker_refuses_non_adapter_or_mismatched_signer",
        },
        {
            "id": "signer-skip-algorithm-check",
            "file": "src/broker_service.py",
            "old": "            if (\n                type(algorithm_id) is not str\n                or algorithm_id != SIGN_ALGORITHM\n            ):\n                raise BrokerPolicyError(\"signer algorithm is not supported\")",
            "new": "            if False:\n                raise BrokerPolicyError(\"signer algorithm is not supported\")",
            "test": "tests/test_signer_adapter.py::test_broker_refuses_non_adapter_or_mismatched_signer",
        },
        {
            "id": "signer-skip-key-ref-check",
            "file": "src/broker_service.py",
            "old": "            if not isinstance(key_ref, KeyRef):\n                raise BrokerPolicyError(\"signer key reference is invalid\")",
            "new": "            if False:\n                raise BrokerPolicyError(\"signer key reference is invalid\")",
            "test": "tests/test_signer_adapter.py::test_broker_refuses_non_adapter_or_mismatched_signer",
        },
        {
            "id": "signer-skip-key-ref-key-id-match",
            "file": "src/broker_service.py",
            "old": "            if key_ref_key_id != key_id:\n                raise BrokerPolicyError(\n                    \"signer key reference key_id does not match\"\n                )",
            "new": "            if False:\n                raise BrokerPolicyError(\n                    \"signer key reference key_id does not match\"\n                )",
            "test": "tests/test_signer_adapter.py::test_broker_refuses_key_ref_key_id_mismatch",
        },
        {
            "id": "signer-skip-key-id-match",
            "file": "src/broker_service.py",
            "old": "            if type(live_key_id) is not str or live_key_id != key_id:\n                raise BrokerPolicyError(\"signer must match its key_id\")",
            "new": "            if False:\n                raise BrokerPolicyError(\"signer must match its key_id\")",
            "test": "tests/test_signer_adapter.py::test_broker_refuses_non_adapter_or_mismatched_signer",
        },
        {
            "id": "signer-skip-binding-check",
            "file": "src/broker_service.py",
            "old": "            if not self._signer_binding_current(key_id, signer):\n                return self._refuse(\"sign provider binding changed\", **base)",
            "new": "            if False:\n                return self._refuse(\"sign provider binding changed\", **base)",
            "test": "tests/test_signer_adapter.py::test_broker_refuses_post_construction_signer_mutation",
        },
        {
            "id": "signer-skip-health-check",
            "file": "src/broker_service.py",
            "old": "            if not self._signer_healthy(signer):",
            "new": "            if False:",
            "test": "tests/test_signer_adapter.py::test_broker_refuses_unhealthy_adapter_without_calling_sign",
        },
        {
            "id": "signer-accept-truthy-health",
            "file": "src/broker_service.py",
            "old": "            return signer.health() is True",
            "new": "            return bool(signer.health())",
            "test": "tests/test_signer_adapter.py::test_broker_refuses_unhealthy_adapter_without_calling_sign",
        },
        {
            "id": "signer-skip-statement-verification",
            "file": "src/broker_service.py",
            "old": "        if not verify_signed_statement(\n            statement, public, expected_era=0\n        ):",
            "new": "        if False:",
            "test": "tests/test_signer_adapter.py::test_broker_refuses_statement_signed_by_wrong_key_with_matching_payload",
        },
        {
            "id": "signer-skip-payload-binding",
            "file": "src/broker_service.py",
            "old": "        return value == message.hex()",
            "new": "        return True",
            "test": "tests/test_signer_adapter.py::test_broker_binds_statement_payload_to_requested_message",
        },
        {
            "id": "signer-skip-exact-statement-type",
            "file": "src/broker_service.py",
            "old": "        if type(statement) is not dict:",
            "new": "        if False:",
            "test": "tests/test_signer_adapter.py::test_broker_refuses_statement_dict_subclass_get_override",
        },
        {
            "id": "signer-skip-exact-payload-type",
            "file": "src/broker_service.py",
            "old": "        if type(payload) is not dict or len(payload) != 1:",
            "new": "        if False:",
            "test": "tests/test_signer_adapter.py::test_broker_refuses_payload_subclass_extra_field",
        },
        {
            "id": "signer-skip-live-keyref-fields",
            "file": "src/broker_service.py",
            "old": "            if (\n                type(live_ref_key_id) is not str\n                or type(live_ref_version) is not str\n                or live_ref_key_id != pinned_key_id\n                or live_ref_version != pinned_version\n            ):",
            "new": "            if False:",
            "test": "tests/test_signer_adapter.py::test_broker_refuses_lying_keyref_subclass_mutation",
        },
        {
            "id": "signer-skip-live-algorithm-exact-type",
            "file": "src/broker_service.py",
            "old": "            if type(live_algorithm) is not str or live_algorithm != algorithm_id:",
            "new": "            if live_algorithm != algorithm_id:",
            "test": "tests/test_signer_adapter.py::test_broker_refuses_str_subclass_comparison_override",
        },
        {
            "id": "signer-skip-postsign-binding-check",
            "file": "src/broker_service.py",
            "old": "            if not self._signer_binding_current(key_id, signer):\n                return self._refuse(\n                    \"sign provider binding changed\",\n                    message_digest=message_digest,\n                    **base,\n                )",
            "new": "            if False:\n                return self._refuse(\n                    \"sign provider binding changed\",\n                    message_digest=message_digest,\n                    **base,\n                )",
            "test": "tests/test_signer_adapter.py::test_broker_refuses_binding_change_during_sign",
        },
        {
            "id": "signer-keyref-skip-key-id-check",
            "file": "src/signer_adapter.py",
            "old": "        if not isinstance(self.key_id, str) or not _KEY_ID_RE.match(self.key_id):",
            "new": "        if False:",
            "test": "tests/test_signer_adapter.py::test_key_ref_refuses_malformed_key_ids",
        },
        {
            "id": "signer-keyref-skip-version-check",
            "file": "src/signer_adapter.py",
            "old": "        if not isinstance(self.version, str) or not _KEY_VERSION_RE.match(\n            self.version\n        ):",
            "new": "        if False:",
            "test": "tests/test_signer_adapter.py::test_key_ref_refuses_malformed_versions",
        },
        {
            "id": "tls-client-disable-hostname-and-ca",
            "file": "src/transport_tls.py",
            "old": "        context.check_hostname = True\n        context.verify_mode = ssl.CERT_REQUIRED",
            "new": "        context.check_hostname = False\n        context.verify_mode = ssl.CERT_NONE",
            "test": "tests/test_transport_tls.py::test_tls_client_refuses_untrusted_server_ca",
        },
        {
            "id": "tls-client-allow-tls12",
            "file": "src/transport_tls.py",
            "old": "        context.minimum_version = ssl.TLSVersion.TLSv1_3\n        context.maximum_version = ssl.TLSVersion.TLSv1_3\n        context.check_hostname = True",
            "new": "        context.minimum_version = ssl.TLSVersion.TLSv1_2\n        context.maximum_version = ssl.TLSVersion.TLSv1_3\n        context.check_hostname = True",
            "test": "tests/test_transport_tls.py::test_tls_client_refuses_tls12_only_server",
        },
        {
            "id": "tls-server-allow-tls12",
            "file": "src/transport_tls.py",
            "old": "        context.minimum_version = ssl.TLSVersion.TLSv1_3\n        context.maximum_version = ssl.TLSVersion.TLSv1_3\n        context.verify_mode = ssl.CERT_REQUIRED",
            "new": "        context.minimum_version = ssl.TLSVersion.TLSv1_2\n        context.maximum_version = ssl.TLSVersion.TLSv1_3\n        context.verify_mode = ssl.CERT_REQUIRED",
            "test": "tests/test_transport_tls.py::test_tls_server_refuses_tls12_client",
        },
        {
            "id": "tls-server-skip-client-certificate",
            "file": "src/transport_tls.py",
            "old": "        context.verify_mode = ssl.CERT_REQUIRED\n        context.num_tickets = 0",
            "new": "        context.verify_mode = ssl.CERT_NONE\n        context.num_tickets = 0",
            "test": "tests/test_transport_tls.py::test_tls_transport_authenticates_mutual_tls_and_round_trips_signed_request",
        },
        {
            "id": "tls-server-skip-session-ticket-disable",
            "file": "src/transport_tls.py",
            "old": "        context.verify_mode = ssl.CERT_REQUIRED\n        context.num_tickets = 0",
            "new": "        context.verify_mode = ssl.CERT_REQUIRED\n        context.num_tickets = 2",
            "test": "tests/test_transport_tls.py::test_tls_contexts_disable_session_resumption",
        },
        {
            "id": "tls-skip-caller-cn-match",
            "file": "src/transport_tls.py",
            "old": "    return caller_id == peer_common_name",
            "new": "    return True",
            "test": "tests/test_transport_tls.py::test_tls_server_refuses_client_certificate_cn_mismatch_with_caller",
        },
        {
            "id": "tls-skip-multiple-cn-refusal",
            "file": "src/transport_tls.py",
            "old": "    if len(names) != 1 or type(names[0]) is not str or not names[0]:",
            "new": "    if len(names) == 0 or type(names[0]) is not str or not names[0]:",
            "test": "tests/test_transport_tls.py::test_tls_server_refuses_client_certificate_with_multiple_common_names",
        },
        {
            "id": "tls-skip-response-size-bound",
            "file": "src/transport_tls.py",
            "old": "    if len(raw) > MAX_RESPONSE_BYTES:",
            "new": "    if False:",
            "test": "tests/test_transport_tls.py::test_tls_client_refuses_oversized_response",
        },
        {
            "id": "tls-skip-response-object-type",
            "file": "src/transport_tls.py",
            "old": "    if type(response) is not dict:",
            "new": "    if False:",
            "test": "tests/test_transport_tls.py::test_tls_client_refuses_non_object_json_response",
        },
        {
            "id": "tls-skip-request-size-bound",
            "file": "src/transport_tls.py",
            "old": "                if len(data) > self._max_request_bytes:",
            "new": "                if False:",
            "test": "tests/test_transport_tls.py::test_tls_server_enforces_request_size_bound",
        },
        {
            "id": "tls-skip-engine-serialization",
            "file": "src/transport_tls.py",
            "old": "                with self._engine_lock:\n                    response = self._engine.handle_request(request)",
            "new": "                response = self._engine.handle_request(request)",
            "test": "tests/test_transport_tls.py::test_tls_server_serializes_engine_requests",
        },
        {
            "id": "tls-skip-restart-stop-clear",
            "file": "src/transport_tls.py",
            "old": "        self._stop.clear()",
            "new": "        pass",
            "test": "tests/test_transport_tls.py::test_tls_server_can_restart_after_stop",
        },
        {
            "id": "tls-skip-key-mode-check",
            "file": "src/transport_tls.py",
            "old": "    if not _private_key_mode_ok(path):",
            "new": "    if False:",
            "test": "tests/test_transport_tls.py::test_tls_client_refuses_non_owner_only_private_key",
        },
        {
            "id": "tls-key-mode-always-ok",
            "file": "src/transport_tls.py",
            "old": "    return (mode & 0o077) == 0",
            "new": "    return True",
            "test": "tests/test_transport_tls.py::test_tls_client_refuses_non_owner_only_private_key",
        },
        {
            "id": "tls-client-skip-key-mode-call",
            "file": "src/transport_tls.py",
            "old": "        key_path = _require_private_key_path(keyfile, \"keyfile\")\n        self._timeout = _require_timeout(timeout, \"timeout\")",
            "new": "        key_path = _require_path(keyfile, \"keyfile\")\n        self._timeout = _require_timeout(timeout, \"timeout\")",
            "test": "tests/test_transport_tls.py::test_tls_client_refuses_non_owner_only_private_key",
        },
        {
            "id": "tls-server-skip-key-mode-call",
            "file": "src/transport_tls.py",
            "old": "        key_path = _require_private_key_path(keyfile, \"keyfile\")\n        client_ca_path = _require_path(client_ca_file, \"client_ca_file\")",
            "new": "        key_path = _require_path(keyfile, \"keyfile\")\n        client_ca_path = _require_path(client_ca_file, \"client_ca_file\")",
            "test": "tests/test_transport_tls.py::test_tls_server_refuses_non_owner_only_private_key",
        },
        {
            "id": "tls-skip-config-control-chars",
            "file": "src/transport_tls.py",
            "old": "        or value != value.strip()\n        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)",
            "new": "        or value != value.strip()\n        or False",
            "test": "tests/test_transport_tls.py::test_tls_transport_refuses_hostile_configuration_values",
        },
        {
            "id": "tls-config-skip-fspath-exception",
            "file": "src/transport_tls.py",
            "old": "    try:\n        path = os.fspath(value)\n    except Exception as exc:\n        raise BrokerTLSConfigError(f\"{name} must be a filesystem path\") from exc",
            "new": "    try:\n        path = os.fspath(value)\n    except TypeError as exc:\n        raise BrokerTLSConfigError(f\"{name} must be a filesystem path\") from exc",
            "test": "tests/test_transport_tls.py::test_tls_transport_refuses_hostile_configuration_values",
        },
        {
            "id": "tls-config-skip-int-upper-bound",
            "file": "src/transport_tls.py",
            "old": "    if type(value) is not int or not lower <= value <= upper:",
            "new": "    if type(value) is not int:",
            "test": "tests/test_transport_tls.py::test_tls_transport_refuses_hostile_configuration_values",
        },
        {
            "id": "tls-config-allow-bool-timeout",
            "file": "src/transport_tls.py",
            "old": "        type(value) not in (int, float)\n        or not math.isfinite(value)\n        or value <= 0",
            "new": "        type(value) not in (bool, int, float)\n        or not math.isfinite(value)\n        or value <= 0",
            "test": "tests/test_transport_tls.py::test_tls_transport_refuses_hostile_configuration_values",
        },
        {
            "id": "tls-client-skip-total-deadline",
            "file": "src/transport_tls.py",
            "old": "                    while total <= MAX_RESPONSE_BYTES:\n                        tls.settimeout(_remaining_timeout(deadline))\n                        chunk = tls.recv(4096)",
            "new": "                    while total <= MAX_RESPONSE_BYTES:\n                        tls.settimeout(self._timeout)\n                        chunk = tls.recv(4096)",
            "test": "tests/test_transport_tls.py::test_tls_client_enforces_total_exchange_deadline",
        },
        {
            "id": "tls-server-skip-total-deadline",
            "file": "src/transport_tls.py",
            "old": "                while len(data) <= self._max_request_bytes:\n                    tls.settimeout(_remaining_timeout(deadline))\n                    chunk = tls.recv(4096)",
            "new": "                while len(data) <= self._max_request_bytes:\n                    tls.settimeout(self._request_timeout)\n                    chunk = tls.recv(4096)",
            "test": "tests/test_transport_tls.py::test_tls_server_enforces_total_request_deadline_and_releases_slot",
        },
        {
            "id": "tls-deadline-helper-never-expires",
            "file": "src/transport_tls.py",
            "old": "    if remaining <= 0:\n        raise TimeoutError(\"TLS deadline exceeded\")",
            "new": "    if False:\n        raise TimeoutError(\"TLS deadline exceeded\")",
            "test": "tests/test_transport_tls.py::test_remaining_timeout_refuses_expired_deadline",
        },
        {
            "id": "witness-service-disable-client-cert",
            "file": "src/witness_service.py",
            "old": "        context.verify_mode = ssl.CERT_REQUIRED\n        context.num_tickets = 0",
            "new": "        context.verify_mode = ssl.CERT_NONE\n        context.num_tickets = 0",
            "test": "tests/test_witness_transport.py::test_witness_server_context_pins_tls13_and_disables_tickets",
        },
        {
            "id": "witness-service-disable-allowlist",
            "file": "src/witness_service.py",
            "old": "                if peer_common_name not in self._allowed_callers:\n                    return",
            "new": "                if False:\n                    return",
            "test": "tests/test_witness_transport.py::test_witness_server_refuses_client_not_in_allowlist",
        },
        {
            "id": "witness-service-disable-caller-match",
            "file": "src/witness_service.py",
            "old": "    if caller_id != peer_common_name:\n        return None",
            "new": "    if False:\n        return None",
            "test": "tests/test_witness_transport.py::test_witness_server_refuses_caller_id_mismatch",
        },
        {
            "id": "witness-service-skip-schema",
            "file": "src/witness_service.py",
            "old": "    if request.get(\"schema\") != WITNESS_RPC_SCHEMA:\n        return None",
            "new": "    if False:\n        return None",
            "test": "tests/test_witness_transport.py::test_witness_server_refuses_bad_protocol_and_bad_requests",
        },
        {
            "id": "witness-service-skip-sequence-check",
            "file": "src/witness_service.py",
            "old": "        if type(sequence) is not int or sequence < 1:\n            return None",
            "new": "        if False:\n            return None",
            "test": "tests/test_witness_transport.py::test_witness_server_refuses_bad_protocol_and_bad_requests",
        },
        {
            "id": "witness-service-skip-digest-check",
            "file": "src/witness_service.py",
            "old": "        if type(digest) is not str or not _HEX64_RE.match(digest):\n            return None",
            "new": "        if False:\n            return None",
            "test": "tests/test_witness_transport.py::test_witness_server_refuses_bad_protocol_and_bad_requests",
        },
        {
            "id": "witness-service-skip-request-limit",
            "file": "src/witness_service.py",
            "old": "                if len(data) > self._max_request_bytes:\n                    return\n                request = _decode_request(",
            "new": "                if False:\n                    return\n                request = _decode_request(",
            "test": "tests/test_witness_transport.py::test_witness_server_refuses_request_over_configured_limit",
        },
        {
            "id": "witness-service-skip-total-deadline",
            "file": "src/witness_service.py",
            "old": "                while len(data) <= self._max_request_bytes:\n                    tls.settimeout(_remaining_timeout(deadline))\n                    chunk = tls.recv(4096)",
            "new": "                while len(data) <= self._max_request_bytes:\n                    tls.settimeout(self._request_timeout)\n                    chunk = tls.recv(4096)",
            "test": "tests/test_witness_transport.py::test_witness_server_enforces_total_request_deadline",
        },
        {
            "id": "witness-service-disable-tls13",
            "file": "src/witness_service.py",
            "old": "        context.minimum_version = ssl.TLSVersion.TLSv1_3\n        context.maximum_version = ssl.TLSVersion.TLSv1_3\n        context.verify_mode = ssl.CERT_REQUIRED\n        context.num_tickets = 0",
            "new": "        context.minimum_version = ssl.TLSVersion.TLSv1_2\n        context.maximum_version = ssl.TLSVersion.TLSv1_3\n        context.verify_mode = ssl.CERT_REQUIRED\n        context.num_tickets = 0",
            "test": "tests/test_witness_transport.py::test_witness_server_context_pins_tls13_and_disables_tickets",
        },
        {
            "id": "witness-service-enable-tickets",
            "file": "src/witness_service.py",
            "old": "        context.num_tickets = 0",
            "new": "        context.num_tickets = 2",
            "test": "tests/test_witness_transport.py::test_witness_server_context_pins_tls13_and_disables_tickets",
        },
        {
            "id": "witness-service-allow-empty-callers",
            "file": "src/witness_service.py",
            "old": "        if not callers:\n            raise WitnessServiceError(\"allowed_callers must not be empty\")",
            "new": "        if False:\n            raise WitnessServiceError(\"allowed_callers must not be empty\")",
            "test": "tests/test_witness_transport.py::test_witness_hostile_configuration_values",
        },
        {
            "id": "witness-service-skip-max-connections-bound",
            "file": "src/witness_service.py",
            "old": "    if type(value) is not int or not lower <= value <= upper:\n        raise WitnessServiceError(f\"{name} is out of range\")",
            "new": "    if type(value) is not int:\n        raise WitnessServiceError(f\"{name} is out of range\")",
            "test": "tests/test_witness_transport.py::test_witness_hostile_configuration_values",
        },
        {
            "id": "witness-client-disable-hostname",
            "file": "src/witness_client.py",
            "old": "        context.check_hostname = True\n        context.verify_mode = ssl.CERT_REQUIRED",
            "new": "        context.check_hostname = False\n        context.verify_mode = ssl.CERT_REQUIRED",
            "test": "tests/test_witness_transport.py::test_witness_client_refuses_bad_peer_certificates",
        },
        {
            "id": "witness-client-allow-tls12",
            "file": "src/witness_client.py",
            "old": "        context.minimum_version = ssl.TLSVersion.TLSv1_3\n        context.maximum_version = ssl.TLSVersion.TLSv1_3\n        context.check_hostname = True",
            "new": "        context.minimum_version = ssl.TLSVersion.TLSv1_2\n        context.maximum_version = ssl.TLSVersion.TLSv1_3\n        context.check_hostname = True",
            "test": "tests/test_witness_transport.py::test_witness_client_refuses_tls12_only_server",
        },
        {
            "id": "witness-client-skip-receipt-verify",
            "file": "src/witness_client.py",
            "old": "        if not verify_receipt(receipt, self._anchor_public):\n            raise WitnessClientError(\"witness receipt is invalid\")",
            "new": "        if False:\n            raise WitnessClientError(\"witness receipt is invalid\")",
            "test": "tests/test_witness_transport.py::test_witness_client_refuses_substituted_witness_key",
        },
        {
            "id": "witness-client-skip-digest-binding",
            "file": "src/witness_client.py",
            "old": "        if digest is not None and receipt.get(\"digest\") != digest:\n            raise WitnessClientError(\"witness receipt does not bind request\")",
            "new": "        if False:\n            raise WitnessClientError(\"witness receipt does not bind request\")",
            "test": "tests/test_witness_transport.py::test_witness_client_refuses_receipt_not_bound_to_request",
        },
        {
            "id": "witness-client-skip-stream-binding",
            "file": "src/witness_client.py",
            "old": "        if receipt.get(\"stream_id\") != stream_id:\n            raise WitnessClientError(\"witness receipt does not bind request\")",
            "new": "        if False:\n            raise WitnessClientError(\"witness receipt does not bind request\")",
            "test": "tests/test_witness_transport.py::test_witness_client_refuses_receipt_for_another_stream",
        },
        {
            "id": "witness-client-skip-response-size",
            "file": "src/witness_client.py",
            "old": "    if len(raw) > MAX_WITNESS_RESPONSE_BYTES:\n        raise WitnessClientError(\"witness response is too large\")",
            "new": "    if False:\n        raise WitnessClientError(\"witness response is too large\")",
            "test": "tests/test_witness_transport.py::test_witness_client_refuses_oversized_response",
        },
        {
            "id": "witness-client-skip-ok-type",
            "file": "src/witness_client.py",
            "old": "    if type(ok) is not bool:\n        raise WitnessClientError(\"witness response outcome is invalid\")",
            "new": "    if False:\n        raise WitnessClientError(\"witness response outcome is invalid\")",
            "test": "tests/test_witness_transport.py::test_witness_client_refuses_wrong_witness_reply_shapes",
        },
        {
            "id": "witness-client-skip-json-error-wrap",
            "file": "src/witness_client.py",
            "old": "    except (UnicodeDecodeError, ValueError, RecursionError) as exc:\n        raise WitnessClientError(\"witness response is not JSON\") from exc",
            "new": "    except (UnicodeDecodeError,) as exc:\n        raise WitnessClientError(\"witness response is not JSON\") from exc",
            "test": "tests/test_witness_transport.py::test_witness_client_wraps_json_limit_and_deep_nesting_errors",
        },
        {
            "id": "witness-client-skip-total-deadline",
            "file": "src/witness_client.py",
            "old": "                    while total <= MAX_WITNESS_RESPONSE_BYTES:\n                        tls.settimeout(_remaining_timeout(deadline))\n                        chunk = tls.recv(4096)",
            "new": "                    while total <= MAX_WITNESS_RESPONSE_BYTES:\n                        tls.settimeout(self._timeout)\n                        chunk = tls.recv(4096)",
            "test": "tests/test_witness_transport.py::test_witness_client_enforces_total_exchange_deadline",
        },
        {
            "id": "witness-client-skip-key-mode",
            "file": "src/witness_client.py",
            "old": "    if not _private_key_mode_ok(path):\n        raise WitnessClientError(f\"{name} must be owner-only\")",
            "new": "    if False:\n        raise WitnessClientError(f\"{name} must be owner-only\")",
            "test": "tests/test_witness_transport.py::test_witness_private_key_mode_checks",
        },
        {
            "id": "witness-client-skip-caller-token",
            "file": "src/witness_client.py",
            "old": "    if type(value) is not str or not _TOKEN_RE.match(value):\n        raise WitnessClientError(f\"{name} must be a bounded token\")",
            "new": "    if type(value) is not str:\n        raise WitnessClientError(f\"{name} must be a bounded token\")",
            "test": "tests/test_witness_transport.py::test_witness_hostile_configuration_values",
        },
        {
            "id": "witness-client-allow-port-zero",
            "file": "src/witness_client.py",
            "old": "    if not 1 <= value <= 65535:\n        raise WitnessClientError(f\"{name} is out of range\")",
            "new": "    if not 0 <= value <= 65535:\n        raise WitnessClientError(f\"{name} is out of range\")",
            "test": "tests/test_witness_transport.py::test_witness_hostile_configuration_values",
        },
    ]
)

MUTATIONS.extend(
    [
        {
            "id": "revocation-skip-revoked-serial",
            "file": "src/tls_revocation.py",
            "old": "        if crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None:\n            raise TLSRevocationError(\"peer certificate is revoked\")",
            "new": "        if False:\n            raise TLSRevocationError(\"peer certificate is revoked\")",
            "test": "tests/test_tls_revocation.py::test_crl_accepts_unrevoked_peer_and_reloads_rotation",
        },
        {
            "id": "revocation-skip-crl-issuer",
            "file": "src/tls_revocation.py",
            "old": "        if crl.issuer != cert.issuer:\n            raise TLSRevocationError(\"CRL issuer does not match peer certificate\")",
            "new": "        if False:\n            raise TLSRevocationError(\"CRL issuer does not match peer certificate\")",
            "test": "tests/test_tls_revocation.py::test_crl_refuses_wrong_issuer_and_invalid_signature",
        },
        {
            "id": "revocation-skip-crl-signature",
            "file": "src/tls_revocation.py",
            "old": "        if not signers:\n            raise TLSRevocationError(\"CRL signature or issuer is invalid\")",
            "new": "        if False:\n            raise TLSRevocationError(\"CRL signature or issuer is invalid\")",
            "test": "tests/test_tls_revocation.py::test_crl_refuses_wrong_issuer_and_invalid_signature",
        },
        {
            "id": "revocation-skip-crl-stale",
            "file": "src/tls_revocation.py",
            "old": "        if _as_utc(next_update) < now:\n            raise TLSRevocationError(f\"{label} is stale\")",
            "new": "        if False:\n            raise TLSRevocationError(f\"{label} is stale\")",
            "test": "tests/test_tls_revocation.py::test_crl_refuses_stale_and_future_dated_crls",
        },
        {
            "id": "revocation-skip-crl-future",
            "file": "src/tls_revocation.py",
            "old": "        if _as_utc(this_update).timestamp() > skew:\n            raise TLSRevocationError(f\"{label} is not yet valid\")",
            "new": "        if False:\n            raise TLSRevocationError(f\"{label} is not yet valid\")",
            "test": "tests/test_tls_revocation.py::test_crl_refuses_stale_and_future_dated_crls",
        },
        {
            "id": "revocation-skip-crl-size",
            "file": "src/tls_revocation.py",
            "old": "    if not 1 <= len(data) <= MAX_CRL_BYTES:\n        raise TLSRevocationError(\"CRL file is missing or unreadable\")",
            "new": "    if False:\n        raise TLSRevocationError(\"CRL file is missing or unreadable\")",
            "test": "tests/test_tls_revocation.py::test_crl_refuses_missing_empty_and_malformed_data",
        },
        {
            "id": "revocation-skip-trusted-issuer",
            "file": "src/tls_revocation.py",
            "old": "        if not issuer_certs:\n            raise TLSRevocationError(\"no trusted issuer for peer certificate\")",
            "new": "        if False:\n            raise TLSRevocationError(\"no trusted issuer for peer certificate\")",
            "test": "tests/test_tls_revocation.py::test_peer_missing_or_untrusted_issuer_is_refused",
        },
        {
            "id": "revocation-skip-ocsp-run",
            "file": "src/tls_revocation.py",
            "old": "        if self._ocsp_url is not None:\n            self._check_ocsp(cert, issuer_certs, now, timeout=timeout)",
            "new": "        if False:\n            self._check_ocsp(cert, issuer_certs, now, timeout=timeout)",
            "test": "tests/test_tls_revocation.py::test_ocsp_good_revoked_and_unknown_statuses",
        },
        {
            "id": "revocation-skip-ocsp-revoked",
            "file": "src/tls_revocation.py",
            "old": "        if status == ocsp.OCSPCertStatus.REVOKED:\n            raise TLSRevocationError(\"peer certificate is revoked\")",
            "new": "        if False:\n            raise TLSRevocationError(\"peer certificate is revoked\")",
            "test": "tests/test_tls_revocation.py::test_ocsp_good_revoked_and_unknown_statuses",
        },
        {
            "id": "revocation-skip-ocsp-unknown",
            "file": "src/tls_revocation.py",
            "old": "        if status == ocsp.OCSPCertStatus.UNKNOWN:\n            raise TLSRevocationError(\"OCSP certificate status is unknown\")",
            "new": "        if False:\n            raise TLSRevocationError(\"OCSP certificate status is unknown\")",
            "test": "tests/test_tls_revocation.py::test_ocsp_good_revoked_and_unknown_statuses",
        },
        {
            "id": "revocation-skip-ocsp-serial",
            "file": "src/tls_revocation.py",
            "old": "        if response.serial_number != cert.serial_number:\n            raise TLSRevocationError(\"OCSP response serial does not match\")",
            "new": "        if False:\n            raise TLSRevocationError(\"OCSP response serial does not match\")",
            "test": "tests/test_tls_revocation.py::test_ocsp_malformed_success_and_signature_failures",
        },
        {
            "id": "revocation-skip-ocsp-signature",
            "file": "src/tls_revocation.py",
            "old": "        if not verified:\n            raise TLSRevocationError(\"OCSP responder signature is invalid\")",
            "new": "        if False:\n            raise TLSRevocationError(\"OCSP responder signature is invalid\")",
            "test": "tests/test_tls_revocation.py::test_ocsp_malformed_success_and_signature_failures",
        },
        {
            "id": "revocation-skip-ocsp-status",
            "file": "src/tls_revocation.py",
            "old": "        if response.response_status != ocsp.OCSPResponseStatus.SUCCESSFUL:\n            raise TLSRevocationError(\"OCSP response is not successful\")",
            "new": "        if False:\n            raise TLSRevocationError(\"OCSP response is not successful\")",
            "test": "tests/test_tls_revocation.py::test_ocsp_stale_future_and_unsuccessful_responses_refused",
        },
        {
            "id": "revocation-skip-ocsp-http-status",
            "file": "src/tls_revocation.py",
            "old": "    if not lines or len(lines[0].split(b\" \")) < 2 or lines[0].split(b\" \")[1] != b\"200\":\n        raise TLSRevocationError(\"OCSP HTTP status is not 200\")",
            "new": "    if False:\n        raise TLSRevocationError(\"OCSP HTTP status is not 200\")",
            "test": "tests/test_tls_revocation.py::test_ocsp_http_failures_and_total_deadline_fail_closed",
        },
        {
            "id": "revocation-skip-ocsp-deadline",
            "file": "src/tls_revocation.py",
            "old": "                    sock.settimeout(_remaining(deadline))\n                    chunk = sock.recv(4096)",
            "new": "                    sock.settimeout(timeout)\n                    chunk = sock.recv(4096)",
            "test": "tests/test_tls_revocation.py::test_ocsp_http_failures_and_total_deadline_fail_closed",
        },
        {
            "id": "revocation-skip-unsupported-algorithm-wrap",
            "file": "src/tls_revocation.py",
            "old": "            except (TLSRevocationError, UnsupportedAlgorithm):\n                continue",
            "new": "            except TLSRevocationError:\n                continue",
            "test": "tests/test_tls_revocation.py::test_ocsp_unknown_signature_algorithm_is_wrapped",
        },
        {
            "id": "revocation-ignore-call-timeout",
            "file": "src/tls_revocation.py",
            "old": "        budget = (\n            self._ocsp_timeout\n            if timeout is None\n            else min(self._ocsp_timeout, timeout)\n        )",
            "new": "        budget = self._ocsp_timeout",
            "test": "tests/test_tls_revocation.py::test_policy_timeout_argument_bounds_ocsp_lookup",
        },
        {
            "id": "transport-client-skip-revocation",
            "file": "src/transport_tls.py",
            "old": "                    tls.settimeout(_remaining_timeout(deadline))\n                    self._revocation.check_peer_certificate(\n                        tls.getpeercert(binary_form=True),\n                        timeout=_remaining_timeout(deadline),\n                    )\n                    tls.sendall(data)",
            "new": "                    tls.settimeout(_remaining_timeout(deadline))\n                    tls.sendall(data)",
            "test": "tests/test_transport_tls.py::test_tls_client_refuses_revoked_server_certificate",
        },
        {
            "id": "transport-client-skip-revocation-timeout",
            "file": "src/transport_tls.py",
            "old": "                    self._revocation.check_peer_certificate(\n                        tls.getpeercert(binary_form=True),\n                        timeout=_remaining_timeout(deadline),\n                    )",
            "new": "                    self._revocation.check_peer_certificate(\n                        tls.getpeercert(binary_form=True)\n                    )",
            "test": "tests/test_transport_tls.py::test_tls_client_deadline_bounds_slow_ocsp_lookup",
        },
        {
            "id": "transport-server-skip-revocation",
            "file": "src/transport_tls.py",
            "old": "                self._revocation.check_peer_certificate(\n                    tls.getpeercert(binary_form=True),\n                    timeout=_remaining_timeout(deadline),\n                )\n                peer_common_name = _peer_common_name(tls)",
            "new": "                peer_common_name = _peer_common_name(tls)",
            "test": "tests/test_transport_tls.py::test_tls_server_refuses_revoked_client_certificate",
        },
        {
            "id": "transport-server-skip-revocation-timeout",
            "file": "src/transport_tls.py",
            "old": "                self._revocation.check_peer_certificate(\n                    tls.getpeercert(binary_form=True),\n                    timeout=_remaining_timeout(deadline),\n                )",
            "new": "                self._revocation.check_peer_certificate(\n                    tls.getpeercert(binary_form=True)\n                )",
            "test": "tests/test_transport_tls.py::test_tls_server_request_deadline_bounds_slow_ocsp_lookup",
        },
        {
            "id": "witness-client-skip-revocation",
            "file": "src/witness_client.py",
            "old": "                    self._revocation.check_peer_certificate(\n                        tls.getpeercert(binary_form=True),\n                        timeout=_remaining_timeout(deadline),\n                    )\n                    tls.sendall(data)",
            "new": "                    tls.sendall(data)",
            "test": "tests/test_witness_transport.py::test_witness_client_refuses_revoked_server_certificate",
        },
        {
            "id": "witness-client-skip-revocation-timeout",
            "file": "src/witness_client.py",
            "old": "                    self._revocation.check_peer_certificate(\n                        tls.getpeercert(binary_form=True),\n                        timeout=_remaining_timeout(deadline),\n                    )",
            "new": "                    self._revocation.check_peer_certificate(\n                        tls.getpeercert(binary_form=True)\n                    )",
            "test": "tests/test_witness_transport.py::test_witness_client_deadline_bounds_slow_ocsp_lookup",
        },
        {
            "id": "witness-service-skip-revocation",
            "file": "src/witness_service.py",
            "old": "                self._revocation.check_peer_certificate(\n                    tls.getpeercert(binary_form=True),\n                    timeout=_remaining_timeout(deadline),\n                )\n                peer_common_name = _peer_common_name(tls)",
            "new": "                peer_common_name = _peer_common_name(tls)",
            "test": "tests/test_witness_transport.py::test_witness_server_refuses_revoked_client_certificate",
        },
        {
            "id": "witness-service-skip-revocation-timeout",
            "file": "src/witness_service.py",
            "old": "                self._revocation.check_peer_certificate(\n                    tls.getpeercert(binary_form=True),\n                    timeout=_remaining_timeout(deadline),\n                )",
            "new": "                self._revocation.check_peer_certificate(\n                    tls.getpeercert(binary_form=True)\n                )",
            "test": "tests/test_witness_transport.py::test_witness_server_request_deadline_bounds_slow_ocsp_lookup",
        },
    ]
)


MUTATIONS.extend(
    [
        {
            "id": "composite-skip-capability-check",
            "file": "src/composite_signer.py",
            "old": "        if supported is not True:\n            raise SignerAdapterError(\"signing provider does not support the required half\")",
            "new": "        if False:\n            raise SignerAdapterError(\"signing provider does not support the required half\")",
            "test": "tests/test_composite_signer.py::test_composite_refuses_capability_missing",
        },
        {
            "id": "composite-skip-health-check",
            "file": "src/composite_signer.py",
            "old": "            return self._classical.health() is True and self._pqc.health() is True",
            "new": "            return True",
            "test": "tests/test_composite_signer.py::test_composite_unhealthy_half_refuses_without_signing",
        },
        {
            "id": "composite-skip-statement-verification",
            "file": "src/composite_signer.py",
            "old": "        if not PC.verify_signed_statement(statement, self._public, expected_era=0):\n            raise SignerAdapterError(\"signer returned invalid statement\")",
            "new": "        if False:\n            raise SignerAdapterError(\"signer returned invalid statement\")",
            "test": "tests/test_composite_signer.py::test_composite_malformed_half_signature_is_refused",
        },
        {
            "id": "composite-skip-message-validation",
            "file": "src/composite_signer.py",
            "old": "        if type(message) is not bytes or not message:\n            raise SignerAdapterError(\"message must be non-empty bytes\")",
            "new": "        if False:\n            raise SignerAdapterError(\"message must be non-empty bytes\")",
            "test": "tests/test_composite_signer.py::test_composite_validates_message_and_hides_handles",
        },
        {
            "id": "pkcs11-capability-skip-mechanism",
            "file": "src/pkcs11_backend.py",
            "old": "        if not any(self._mechanism_name(m) == want for m in supported):\n            return False",
            "new": "        if False:\n            return False",
            "test": "tests/test_pkcs11_backend.py::test_pkcs11_capability_requires_mechanism",
        },
        {
            "id": "pkcs11-sign-skip-error-wrap",
            "file": "src/pkcs11_backend.py",
            "old": "        except Exception:\n            raise SignerAdapterError(\"PKCS#11 signing failed\") from None",
            "new": "        except Exception:\n            raise",
            "test": "tests/test_pkcs11_backend.py::test_pkcs11_sign_failure_wraps_without_leaking_pin",
        },
    ]
)


MUTATIONS.extend(
    [
        {
            "id": "metrics-skip-reason-validation",
            "file": "src/production_metrics.py",
            "old": "    if type(reason) is not str or reason not in ALLOWED_REASONS:\n        raise MetricsError(\"reason label must be an allowlisted reason token\")",
            "new": "    if False:\n        raise MetricsError(\"reason label must be an allowlisted reason token\")",
            "test": "tests/test_production_metrics.py::test_metrics_refuses_unknown_names_and_bad_labels",
        },
        {
            "id": "metrics-skip-negative-amount",
            "file": "src/production_metrics.py",
            "old": "        if (\n            type(amount) is not int\n            or isinstance(amount, bool)\n            or amount < 0\n            or amount > MAX_ABS_VALUE\n        ):\n            raise MetricsError(\"counter increment must be a bounded non-negative int\")",
            "new": "        if False:\n            raise MetricsError(\"counter increment must be a bounded non-negative int\")",
            "test": "tests/test_production_metrics.py::test_metrics_refuses_bad_counter_and_gauge_values",
        },
        {
            "id": "metrics-skip-gauge-finite-check",
            "file": "src/production_metrics.py",
            "old": "        if (\n            isinstance(value, bool)\n            or not isinstance(value, (int, float))\n            or value != value\n            or value in (float(\"inf\"), float(\"-inf\"))\n            or abs(value) > MAX_ABS_VALUE\n        ):\n            raise MetricsError(\"gauge value must be a bounded finite number\")",
            "new": "        if False:\n            raise MetricsError(\"gauge value must be a bounded finite number\")",
            "test": "tests/test_production_metrics.py::test_metrics_refuses_bad_counter_and_gauge_values",
        },
        {
            "id": "metrics-http-skip-path-check",
            "file": "src/metrics_http.py",
            "old": "                if len(self.path) > MAX_PATH or self.path != \"/metrics\":\n                    self._send(404, b\"not found\\n\", \"text/plain; charset=utf-8\")\n                    return",
            "new": "                if False:\n                    self._send(404, b\"not found\\n\", \"text/plain; charset=utf-8\")\n                    return",
            "test": "tests/test_metrics_http.py::test_metrics_http_serves_only_metrics_get_and_head",
        },
        {
            "id": "metrics-http-accept-post",
            "file": "src/metrics_http.py",
            "old": "            do_POST = _refuse",
            "new": "            do_POST = do_GET",
            "test": "tests/test_metrics_http.py::test_metrics_http_serves_only_metrics_get_and_head",
        },
    ]
)


MUTATIONS.extend(
    [
        {
            "id": "key-store-skip-project-tree-check",
            "file": "src/key_store.py",
            "old": "    if not isinstance(keypair, PC.HybridKeyPair):\n        raise KeyStoreError(\"keypair must be a HybridKeyPair\")\n    target = Path(path)\n    if target.is_symlink() or _inside_project(target):\n        raise KeyStoreError(\"key file must be outside the project tree and not a symlink\")",
            "new": "    if not isinstance(keypair, PC.HybridKeyPair):\n        raise KeyStoreError(\"keypair must be a HybridKeyPair\")\n    target = Path(path)\n    if target.is_symlink():\n        raise KeyStoreError(\"key file must be outside the project tree and not a symlink\")",
            "test": "tests/test_key_store.py::test_key_store_refuses_project_tree_and_bad_seeds",
        },
        {
            "id": "witness-launcher-skip-required-check",
            "file": "src/witness_launcher.py",
            "old": "        if type(value) is not str or not value.strip():\n            raise LauncherError(f\"missing configuration: {name}\")",
            "new": "        if False:\n            raise LauncherError(f\"missing configuration: {name}\")",
            "test": "tests/test_witness_launcher.py::test_parse_config_refuses_missing_and_bad_values",
        },
        {
            "id": "broker-launcher-skip-required-check",
            "file": "src/broker_launcher.py",
            "old": "        if type(value) is not str or not value.strip():\n            raise LauncherError(f\"missing configuration: {name}\")",
            "new": "        if False:\n            raise LauncherError(f\"missing configuration: {name}\")",
            "test": "tests/test_broker_launcher.py::test_broker_config_parse_and_defaults",
        },
        {
            "id": "broker-endpoint-skip-wildcard-check",
            "file": "src/broker_launcher.py",
            "old": "    if host in (\"*\", \"0.0.0.0\", \"::\"):\n        raise LauncherError(\"wildcard witness endpoints are not allowed\")",
            "new": "    if False:\n        raise LauncherError(\"wildcard witness endpoints are not allowed\")",
            "test": "tests/test_broker_launcher.py::test_anchor_public_loader_and_endpoint_validation",
        },
    ]
)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _run_pytest(args: list[str]) -> tuple[int, str]:
    for cache in (ROOT / "src" / "__pycache__", ROOT / "tests" / "__pycache__"):
        shutil.rmtree(cache, ignore_errors=True)
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", *args, "-q", "--tb=short", "-p", "no:cacheprovider"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=180,
    )
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def main() -> int:
    baseline_rc, baseline_out = _run_pytest(["tests"])
    lines = [f"mutation check {datetime.now(timezone.utc).isoformat()}"]
    lines.append(f"baseline pytest tests: exit={baseline_rc}")
    lines.append(baseline_out.strip())
    print(lines[-1])
    if baseline_rc != 0:
        print("baseline failed; mutation check not run")
        return 1

    caught = 0
    missed = 0
    for mutation in MUTATIONS:
        path = ROOT / mutation["file"]
        original = path.read_bytes()
        before = _sha256(original)
        old = mutation["old"].encode("utf-8")
        new = mutation["new"].encode("utf-8")
        count = original.count(old)
        if count != 1:
            lines.append(
                f"{mutation['id']}: UNAPPLIED anchor count={count} (need 1)"
            )
            print(lines[-1])
            missed += 1
            continue
        mutated = original.replace(old, new, 1)
        path.write_bytes(mutated)
        try:
            rc, out = _run_pytest([mutation["test"]])
        finally:
            path.write_bytes(original)
            for cache in (ROOT / "src" / "__pycache__", ROOT / "tests" / "__pycache__"):
                shutil.rmtree(cache, ignore_errors=True)
        after = _sha256(path.read_bytes())
        failed = re.search(r"(\d+) failed", out)
        skipped = re.search(r"(\d+) skipped", out)
        caught_here = rc == 1 and bool(failed) and int(failed.group(1)) > 0
        if skipped:
            caught_here = False
        status = "CAUGHT" if caught_here else "MISSED"
        if caught_here:
            caught += 1
        else:
            missed += 1
        lines.append(
            f"{mutation['id']}: {status} test={mutation['test']} "
            f"exit={rc} failed={failed.group(1) if failed else 0} "
            f"skipped={skipped.group(1) if skipped else 0} "
            f"restored={before == after} sha256={before}"
        )
        if not caught_here:
            lines.append(out.strip())
        print(lines[-1])

    lines.append(f"summary: caught={caught} missed={missed} total={len(MUTATIONS)}")
    print(lines[-1])
    evidence_dir = ROOT / "evidence"
    evidence_dir.mkdir(exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_path = evidence_dir / f"mutation-check-{stamp}.txt"
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"log: {log_path}")
    return 0 if missed == 0 and caught == len(MUTATIONS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
