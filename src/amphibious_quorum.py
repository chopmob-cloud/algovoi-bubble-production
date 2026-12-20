# SPDX-License-Identifier: Apache-2.0
"""Amphibious quorum and weighted foam-margin policy overlays.

Amphibious quorum requires valid hybrid approvals from every configured phase
(water/air) across distinct custody domains. Foam margin measures how much
custody concentration is needed to reach the share threshold: a spread set is
resilient to one domain, a coarsened set is refused before era use.

Honest limits:
- Software approvals cannot stop compromise of a threshold number of domains
  or of a quorum host that collects approvals. Domain and phase identities are
  registered metadata, not remote attestation.
- The foam report is a static policy calculation over supplied weights. It is
  not a live health probe and never destroys or reshards shares.
- This overlay does not alter ERA derivation, the seal format or I9.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import math
import re
from typing import Any

from production_common import (
    PRODUCTION_SUITE,
    HybridKeyPair,
    HybridPublicKey,
    sign_payload,
    verify_signed_statement,
)

SCHEMA = "bubble-amphibious-quorum-v1"
APPROVAL_TYPE = "bubble-amphibious-approval-v1"
REQUEST_TYPE = "bubble-amphibious-request-v1"
PHASES = ("water", "air")

_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_REQUEST_KEYS = {
    "schema",
    "type",
    "request_id",
    "action_digest",
    "era",
    "nonce",
}
_APPROVAL_KEYS = _REQUEST_KEYS | {"approver_id", "domain", "phase"}


class AmphibiousError(ValueError):
    """Base error for amphibious quorum and foam policy."""


class FoamPolicyError(AmphibiousError):
    """Raised when a foam-margin report is refused."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return False
    return math.isfinite(number)


def _token(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _TOKEN_RE.match(value):
        raise AmphibiousError(f"{name} must be a token of 1-64 safe characters")
    return value


def _hex64(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.match(value):
        raise AmphibiousError(f"{name} must be 64 lowercase hex characters")
    return value


@dataclass(frozen=True)
class Approver:
    approver_id: str
    domain: str
    phase: str
    public: HybridPublicKey

    def __post_init__(self) -> None:
        _token(self.approver_id, "approver_id")
        _token(self.domain, "domain")
        if self.phase not in PHASES:
            raise AmphibiousError(f"phase must be one of {PHASES}")
        if not isinstance(self.public, HybridPublicKey):
            raise AmphibiousError("approver public key is required")


def register_approver(
    approver_id: str, domain: str, phase: str
) -> tuple[Approver, HybridKeyPair]:
    if phase not in PHASES:
        raise AmphibiousError(f"phase must be one of {PHASES}")
    keypair = HybridKeyPair.generate()
    return (
        Approver(
            approver_id=_token(approver_id, "approver_id"),
            domain=_token(domain, "domain"),
            phase=phase,
            public=keypair.public,
        ),
        keypair,
    )


def create_request(
    *, request_id: str, action_digest: str, era: int, nonce: str
) -> dict[str, Any]:
    if not _is_int(era) or era < 1:
        raise AmphibiousError("era must be an integer >= 1")
    return {
        "schema": SCHEMA,
        "type": REQUEST_TYPE,
        "request_id": _token(request_id, "request_id"),
        "action_digest": _hex64(action_digest, "action_digest"),
        "era": era,
        "nonce": _token(nonce, "nonce"),
    }


def _check_request(request: Any) -> dict[str, Any]:
    if not isinstance(request, dict) or set(request) != _REQUEST_KEYS:
        raise AmphibiousError("malformed request shape")
    if request.get("schema") != SCHEMA or request.get("type") != REQUEST_TYPE:
        raise AmphibiousError("wrong request schema or type")
    return create_request(
        request_id=request["request_id"],
        action_digest=request["action_digest"],
        era=request["era"],
        nonce=request["nonce"],
    )


def sign_approval(
    approver: Approver, keypair: HybridKeyPair, request: dict[str, Any]
) -> dict[str, Any]:
    if not isinstance(approver, Approver):
        raise AmphibiousError("approver must be a registered Approver")
    if not isinstance(keypair, HybridKeyPair) or keypair.public != approver.public:
        raise AmphibiousError("keypair does not match approver public key")
    req = _check_request(request)
    payload = {
        **req,
        "type": APPROVAL_TYPE,
        "approver_id": approver.approver_id,
        "domain": approver.domain,
        "phase": approver.phase,
    }
    return sign_payload(
        keypair,
        payload,
        era=req["era"],
        suite_id=PRODUCTION_SUITE,
    )


@dataclass(frozen=True)
class QuorumDecision:
    ok: bool
    reasons: tuple[str, ...]
    approvers: tuple[str, ...]
    domains: tuple[str, ...]
    phases: tuple[str, ...]


def _registry_map(registry: Any) -> dict[str, Approver]:
    if isinstance(registry, Mapping):
        items = list(registry.items())
        for key, value in items:
            if not isinstance(value, Approver):
                raise AmphibiousError("registry entries must be Approver objects")
            if key != value.approver_id:
                raise AmphibiousError("registry keys must match approver_id")
        result = dict(items)
    else:
        try:
            approvers = list(registry)
        except TypeError as exc:
            raise AmphibiousError("registry must be a mapping or iterable") from exc
        result = {}
        for approver in approvers:
            if not isinstance(approver, Approver):
                raise AmphibiousError("registry entries must be Approver objects")
            if approver.approver_id in result:
                raise AmphibiousError(
                    f"duplicate registry approver: {approver.approver_id}"
                )
            result[approver.approver_id] = approver
    for key, value in result.items():
        if not isinstance(value, Approver):
            raise AmphibiousError("registry entries must be Approver objects")
        if key != value.approver_id:
            raise AmphibiousError("registry key mismatch")
    seen_public: set[tuple[bytes, bytes]] = set()
    for value in result.values():
        public_id = (value.public.classical, value.public.pqc)
        if public_id in seen_public:
            raise AmphibiousError(
                "duplicate approver public key across registry entries"
            )
        seen_public.add(public_id)
    return result


def evaluate_quorum(
    request: dict[str, Any],
    approvals: Any,
    registry: Any,
    *,
    threshold: int,
    min_domains: int | None = None,
    required_phases: tuple[str, ...] = PHASES,
) -> QuorumDecision:
    if not _is_int(threshold) or threshold < 1:
        raise AmphibiousError("threshold must be an integer >= 1")
    if min_domains is None:
        min_domains = threshold
    if not _is_int(min_domains) or min_domains < 1:
        raise AmphibiousError("min_domains must be an integer >= 1")
    if (
        not isinstance(required_phases, (tuple, list))
        or not required_phases
        or any(p not in PHASES for p in required_phases)
    ):
        raise AmphibiousError("required_phases must be a non-empty subset of PHASES")
    if len(set(required_phases)) != len(required_phases):
        raise AmphibiousError("required_phases must not contain duplicates")
    try:
        req = _check_request(request)
    except AmphibiousError:
        return QuorumDecision(False, ("malformed_request",), (), (), ())
    try:
        registry_map = _registry_map(registry)
    except AmphibiousError:
        return QuorumDecision(False, ("malformed_registry",), (), (), ())
    if approvals is None or isinstance(
        approvals, (str, bytes, bytearray, Mapping)
    ):
        return QuorumDecision(False, ("malformed_approvals",), (), (), ())
    try:
        supplied = list(approvals)
    except TypeError:
        return QuorumDecision(False, ("malformed_approvals",), (), (), ())

    reasons: list[str] = []
    seen: set[str] = set()
    accepted: list[Approver] = []
    for approval in supplied:
        payload = approval.get("payload") if isinstance(approval, dict) else None
        approver_id = payload.get("approver_id") if isinstance(payload, dict) else None
        label = approver_id if isinstance(approver_id, str) else "unknown"
        if not isinstance(approver_id, str) or approver_id not in registry_map:
            reasons.append(f"unregistered_approver:{label}")
            continue
        if approver_id in seen:
            reasons.append(f"duplicate_approver:{approver_id}")
            continue
        seen.add(approver_id)
        approver = registry_map[approver_id]
        if not verify_signed_statement(
            approval,
            approver.public,
            expected_suite=PRODUCTION_SUITE,
            expected_era=req["era"],
        ):
            reasons.append(f"invalid_approval:{approver_id}")
            continue
        if set(payload) != _APPROVAL_KEYS:
            reasons.append(f"invalid_approval:{approver_id}")
            continue
        if any(payload.get(key) != req.get(key) for key in _REQUEST_KEYS - {"type"}):
            reasons.append(f"invalid_approval:{approver_id}")
            continue
        if (
            payload.get("schema") != SCHEMA
            or payload.get("type") != APPROVAL_TYPE
            or payload.get("approver_id") != approver.approver_id
            or payload.get("domain") != approver.domain
            or payload.get("phase") != approver.phase
        ):
            reasons.append(f"invalid_approval:{approver_id}")
            continue
        accepted.append(approver)

    phases = tuple(sorted({a.phase for a in accepted}))
    domains = tuple(sorted({a.domain for a in accepted}))
    required = tuple(required_phases)
    for phase in sorted(required):
        if phase not in phases:
            reasons.append(f"missing_phase:{phase}")
    need_domains = max(threshold, min_domains)
    if len(domains) < need_domains:
        reasons.append(f"insufficient_domains:{len(domains)}<{need_domains}")
    return QuorumDecision(
        ok=not reasons,
        reasons=tuple(reasons),
        approvers=tuple(sorted(a.approver_id for a in accepted)),
        domains=domains,
        phases=phases,
    )


@dataclass(frozen=True)
class FoamReport:
    ok: bool
    reasons: tuple[str, ...]
    total: float
    distinct_domains: int
    max_domain_weight: float
    domains_to_threshold: int | None
    margin: int


def assess_foam_margin(
    domain_weights: Mapping[str, float],
    *,
    threshold: float,
    max_domain_weight: float = 0.5,
    min_margin: int = 2,
    min_domains: int = 2,
) -> FoamReport:
    if not isinstance(domain_weights, Mapping) or not domain_weights:
        raise AmphibiousError("domain_weights must be a non-empty mapping")
    if not _is_number(threshold) or threshold <= 0:
        raise AmphibiousError("threshold must be a positive finite number")
    if not _is_number(max_domain_weight) or not (0 < max_domain_weight <= 1):
        raise AmphibiousError("max_domain_weight must be in (0, 1]")
    if not _is_int(min_margin) or min_margin < 0:
        raise AmphibiousError("min_margin must be a non-negative int")
    if not _is_int(min_domains) or min_domains < 1:
        raise AmphibiousError("min_domains must be an integer >= 1")

    weights: dict[str, float] = {}
    for domain, weight in domain_weights.items():
        _token(domain, "domain")
        if not _is_number(weight) or weight <= 0:
            raise AmphibiousError("every domain weight must be positive and finite")
        weights[domain] = float(weight)
    total = sum(weights.values())
    if not math.isfinite(total):
        raise AmphibiousError("total domain weight must be finite")
    max_weight = max(weights.values()) / total
    ordered = sorted(weights.values(), reverse=True)
    running = 0.0
    domains_to_threshold: int | None = None
    for index, weight in enumerate(ordered, start=1):
        running += weight
        if running >= threshold:
            domains_to_threshold = index
            break

    reasons: list[str] = []
    if total < threshold or domains_to_threshold is None:
        reasons.append("insufficient_shares")
        margin = 0
    else:
        margin = domains_to_threshold
        if margin < min_margin:
            reasons.append("thin_margin")
    if max_weight > max_domain_weight:
        reasons.append("coarsened")
    if len(weights) < min_domains:
        reasons.append("too_few_domains")
    return FoamReport(
        ok=not reasons,
        reasons=tuple(reasons),
        total=float(total),
        distinct_domains=len(weights),
        max_domain_weight=float(max_weight),
        domains_to_threshold=domains_to_threshold,
        margin=margin,
    )


def assert_foam_margin(report: FoamReport) -> None:
    if not isinstance(report, FoamReport) or not report.ok:
        detail = (
            ", ".join(report.reasons)
            if isinstance(report, FoamReport)
            else "invalid report"
        )
        raise FoamPolicyError(f"foam margin refused: {detail}")
