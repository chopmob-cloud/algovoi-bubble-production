# SPDX-License-Identifier: Apache-2.0
"""Surfacing records and burst receipts for custody visibility.

Each custodian periodically signs a surfacing record binding its domain,
share commitment, era and monotonic counter, anchored before acceptance. A
missing surfacing record quarantines a domain for high-risk actions and
raises a rotation alarm; it never destroys or reshards a share and never
blocks the independent I9 destruction path. Burst receipts make an authority
ending explicit and signed.

Honest limits:
- The anchor callable in this module is a local interface, not proof of an
  external witness. A production deployment must supply a separately operated
  anchor and authenticate its receipt format.
- A compromised custodian key can produce a false surfacing or burst receipt;
  this is visibility, not attestation of the custodian's internal state.
- Software monitoring detects only what is submitted; it does not prove no
  quiet extraction occurred. It never imports physical-entropy or AI-proof
  claims.
- The ERA core, seal format and I9 destruction remain unchanged.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import re
from typing import Any, Callable

from production_common import (
    PRODUCTION_SUITE,
    HybridKeyPair,
    HybridPublicKey,
    payload_digest,
    sign_payload,
    verify_signed_statement,
)

SCHEMA = "bubble-surfacing-v1"
SURFACING_TYPE = "bubble-surfacing-record-v1"
BURST_TYPE = "bubble-burst-receipt-v1"

_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_SURFACING_KEYS = {
    "schema",
    "type",
    "custodian_id",
    "domain",
    "share_commitment",
    "era",
    "counter",
}
_BURST_KEYS = {
    "schema",
    "type",
    "custodian_id",
    "domain",
    "share_commitment",
    "era",
    "last_counter",
    "reason",
}
MAX_REASON_LEN = 256


class SurfacingError(ValueError):
    """Base error for surfacing records, monitoring and burst receipts."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _token(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _TOKEN_RE.match(value):
        raise SurfacingError(f"{name} must be a token of 1-64 safe characters")
    return value


def _hex64(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.match(value):
        raise SurfacingError(f"{name} must be 64 lowercase hex characters")
    return value


@dataclass(frozen=True)
class Custodian:
    custodian_id: str
    domain: str
    share_commitment: str
    public: HybridPublicKey

    def __post_init__(self) -> None:
        _token(self.custodian_id, "custodian_id")
        _token(self.domain, "domain")
        _hex64(self.share_commitment, "share_commitment")
        if not isinstance(self.public, HybridPublicKey):
            raise SurfacingError("custodian public key is required")


def register_custodian(
    custodian_id: str, domain: str, share_commitment: str
) -> tuple[Custodian, HybridKeyPair]:
    keypair = HybridKeyPair.generate()
    return (
        Custodian(
            custodian_id=_token(custodian_id, "custodian_id"),
            domain=_token(domain, "domain"),
            share_commitment=_hex64(share_commitment, "share_commitment"),
            public=keypair.public,
        ),
        keypair,
    )


def _check_pair(custodian: Custodian, keypair: HybridKeyPair) -> None:
    if not isinstance(custodian, Custodian):
        raise SurfacingError("custodian must be a registered Custodian")
    if not isinstance(keypair, HybridKeyPair) or keypair.public != custodian.public:
        raise SurfacingError("keypair does not match custodian public key")


def make_surfacing_record(
    custodian: Custodian,
    keypair: HybridKeyPair,
    *,
    era: int,
    counter: int,
) -> dict[str, Any]:
    _check_pair(custodian, keypair)
    if not _is_int(era) or era < 1:
        raise SurfacingError("era must be an integer >= 1")
    if not _is_int(counter) or counter < 1:
        raise SurfacingError("counter must be an integer >= 1")
    payload = {
        "schema": SCHEMA,
        "type": SURFACING_TYPE,
        "custodian_id": custodian.custodian_id,
        "domain": custodian.domain,
        "share_commitment": custodian.share_commitment,
        "era": era,
        "counter": counter,
    }
    return sign_payload(
        keypair, payload, era=era, suite_id=PRODUCTION_SUITE
    )


def make_burst_receipt(
    custodian: Custodian,
    keypair: HybridKeyPair,
    *,
    era: int,
    last_counter: int,
    reason: str,
) -> dict[str, Any]:
    _check_pair(custodian, keypair)
    if not _is_int(era) or era < 1:
        raise SurfacingError("era must be an integer >= 1")
    if not _is_int(last_counter) or last_counter < 0:
        raise SurfacingError("last_counter must be an integer >= 0")
    if not isinstance(reason, str) or not reason.strip() or len(reason) > MAX_REASON_LEN:
        raise SurfacingError("reason must be a non-empty bounded string")
    payload = {
        "schema": SCHEMA,
        "type": BURST_TYPE,
        "custodian_id": custodian.custodian_id,
        "domain": custodian.domain,
        "share_commitment": custodian.share_commitment,
        "era": era,
        "last_counter": last_counter,
        "reason": reason,
    }
    return sign_payload(keypair, payload, era=era, suite_id=PRODUCTION_SUITE)


def verify_burst_receipt(
    receipt: Any,
    custodian: Custodian,
    *,
    expected_era: int | None = None,
) -> bool:
    try:
        if not isinstance(custodian, Custodian):
            return False
        if not isinstance(receipt, dict):
            return False
        payload = receipt.get("payload")
        if not isinstance(payload, dict) or set(payload) != _BURST_KEYS:
            return False
        era = payload.get("era")
        if not _is_int(era) or era < 1:
            return False
        if expected_era is not None:
            if not _is_int(expected_era) or expected_era != era:
                return False
        if not verify_signed_statement(
            receipt,
            custodian.public,
            expected_suite=PRODUCTION_SUITE,
            expected_era=era,
        ):
            return False
        if payload.get("schema") != SCHEMA or payload.get("type") != BURST_TYPE:
            return False
        if (
            payload.get("custodian_id") != custodian.custodian_id
            or payload.get("domain") != custodian.domain
            or payload.get("share_commitment") != custodian.share_commitment
        ):
            return False
        reason = payload.get("reason")
        if (
            not isinstance(reason, str)
            or not reason.strip()
            or len(reason) > MAX_REASON_LEN
        ):
            return False
        last_counter = payload.get("last_counter")
        if not _is_int(last_counter) or last_counter < 0:
            return False
        return True
    except Exception:
        return False


@dataclass(frozen=True)
class SurfacingReport:
    era: int
    ok: bool
    surfaced: tuple[str, ...]
    missing: tuple[str, ...]
    quarantined: tuple[str, ...]
    requires_rotation: bool
    shares_destroyed: bool = False
    destruction_independent: bool = True


AnchorFn = Callable[[str], Mapping[str, Any]]


class SurfacingMonitor:
    """Verifies surfacing records; missing records never destroy shares."""

    def __init__(
        self,
        registry: Mapping[str, Custodian] | Any,
        *,
        require_anchor: bool = True,
    ) -> None:
        custodians: dict[str, Custodian] = {}
        if isinstance(registry, Mapping):
            items = list(registry.items())
            for key, value in items:
                if not isinstance(value, Custodian):
                    raise SurfacingError("registry entries must be Custodian objects")
                if key != value.custodian_id:
                    raise SurfacingError("registry keys must match custodian_id")
            source = [value for _, value in items]
        else:
            try:
                source = list(registry)
            except TypeError as exc:
                raise SurfacingError("registry must be a mapping or iterable") from exc
        domains: set[str] = set()
        public_keys: set[tuple[bytes, bytes]] = set()
        for custodian in source:
            if not isinstance(custodian, Custodian):
                raise SurfacingError("registry entries must be Custodian objects")
            if custodian.custodian_id in custodians:
                raise SurfacingError(
                    f"duplicate custodian: {custodian.custodian_id}"
                )
            if custodian.domain in domains:
                raise SurfacingError(
                    f"duplicate custodian domain: {custodian.domain}"
                )
            public_id = (custodian.public.classical, custodian.public.pqc)
            if public_id in public_keys:
                raise SurfacingError(
                    "duplicate custodian public key across registry entries"
                )
            custodians[custodian.custodian_id] = custodian
            domains.add(custodian.domain)
            public_keys.add(public_id)
        if not custodians:
            raise SurfacingError("registry must not be empty")
        self._custodians = custodians
        self._require_anchor = bool(require_anchor)
        self._last_counter: dict[str, int] = {}
        self._surfaced: dict[tuple[str, int], dict[str, Any]] = {}

    def submit(self, record: Any, *, anchor: AnchorFn | None = None) -> str:
        if not isinstance(record, dict):
            raise SurfacingError("record must be a signed statement")
        payload = record.get("payload")
        if not isinstance(payload, dict) or set(payload) != _SURFACING_KEYS:
            raise SurfacingError("malformed surfacing record payload")
        custodian_id = payload.get("custodian_id")
        if not isinstance(custodian_id, str) or custodian_id not in self._custodians:
            raise SurfacingError("unregistered custodian")
        custodian = self._custodians[custodian_id]
        era = payload.get("era")
        counter = payload.get("counter")
        if not _is_int(era) or era < 1:
            raise SurfacingError("era must be an integer >= 1")
        if not _is_int(counter) or counter < 1:
            raise SurfacingError("counter must be an integer >= 1")
        if payload.get("schema") != SCHEMA or payload.get("type") != SURFACING_TYPE:
            raise SurfacingError("wrong surfacing schema or type")
        if (
            payload.get("domain") != custodian.domain
            or payload.get("share_commitment") != custodian.share_commitment
        ):
            raise SurfacingError("record does not match registered custodian binding")
        if not verify_signed_statement(
            record,
            custodian.public,
            expected_suite=PRODUCTION_SUITE,
            expected_era=era,
        ):
            raise SurfacingError("surfacing signature is invalid")
        last = self._last_counter.get(custodian_id)
        if last is not None and counter <= last:
            raise SurfacingError("surfacing counter is not strictly increasing")

        digest = payload_digest(payload)
        anchor_receipt: dict[str, Any] | None = None
        if self._require_anchor and anchor is None:
            raise SurfacingError("an external anchor is required before acceptance")
        if anchor is not None:
            if not callable(anchor):
                raise SurfacingError("anchor must be callable")
            try:
                receipt = anchor(digest)
            except Exception as exc:
                raise SurfacingError("anchor failed; record refused") from exc
            if not isinstance(receipt, Mapping):
                raise SurfacingError("anchor receipt must be a mapping")
            if receipt.get("digest") != digest:
                raise SurfacingError("anchor receipt does not bind this record")
            anchor_id = receipt.get("anchor_id")
            if not isinstance(anchor_id, str) or not anchor_id.strip():
                raise SurfacingError("anchor receipt must identify its anchor")
            anchor_receipt = dict(receipt)

        self._last_counter[custodian_id] = counter
        self._surfaced[(custodian.domain, era)] = {
            "digest": digest,
            "anchor": anchor_receipt,
        }
        return digest

    def evaluate(self, *, era: int) -> SurfacingReport:
        if not _is_int(era) or era < 1:
            raise SurfacingError("era must be an integer >= 1")
        domains = sorted({c.domain for c in self._custodians.values()})
        surfaced = tuple(d for d in domains if (d, era) in self._surfaced)
        missing = tuple(d for d in domains if (d, era) not in self._surfaced)
        return SurfacingReport(
            era=era,
            ok=not missing,
            surfaced=surfaced,
            missing=missing,
            quarantined=missing,
            requires_rotation=bool(missing),
            shares_destroyed=False,
            destruction_independent=True,
        )
