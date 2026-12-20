# SPDX-License-Identifier: Apache-2.0
"""Fail-closed production deployment profile for the Bubble overlays.

This is the Phase 1 production gate: a strict, deterministic validator for the
deployment declaration around Bubble's threshold custody, broker, audit, anchor
and private key storage. It does not perform network probes itself; callers must
supply the observed preflight booleans (audit/anchor reachable) and the
validator refuses production readiness when any required property is false.

Honest limits:
- The topology, provider and independence fields are declarations checked for
  internal consistency. They are not remote attestation; per-domain approval
  keys and an external witness are follow-on production work.
- Software cannot stop k colluding custodians or k driven approvers. No
  non-exportable, tamper-resistant, HSM-equivalent, AI-proof or quantum-proof
  claim is made.
- This module does not change the frozen Bubble v1.0.0 tree, ERA KDF, seal
  format or I9 destruction path.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import dataclass
import json
import re
import sys
from typing import Any
from urllib.parse import urlsplit

PROFILE_SCHEMA = "bubble-production-profile-v1"
TOPOLOGY_SCHEMA = "bubble-production-topology-v1"
SUPPORTED_VERSION = 1
MAX_ITEMS = 64
MAX_TOKEN_LEN = 64
MAX_PATH_LEN = 512
MAX_ENDPOINT_LEN = 512
MAX_KDF_PARAM = 10_000_000
MAX_OPTIONAL_CONTROLS = 16
KDFS = frozenset({"argon2id"})
TRANSPORTS = ("unix", "tls")
AUTH_BY_TRANSPORT = {
    "unix": frozenset({"peer_credentials", "signed_request"}),
    "tls": frozenset({"mtls", "signed_request"}),
}
PRODUCTION_MODE = "production"
DIAGNOSTIC_MODE = "read_only_diagnostic"
DEPLOYMENT_MODES = frozenset({PRODUCTION_MODE, DIAGNOSTIC_MODE})
PRIVATE_FILE_MODES = frozenset({"0400", "0600"})

_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_MODE_RE = re.compile(r"^[0-7]{4}\Z")
_SALT_RE = re.compile(r"^[0-9a-f]{64}\Z")
_NONCE_RE = re.compile(r"^[0-9a-f]{24}\Z")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_PATH_RE = re.compile(r"^/[A-Za-z0-9._/-]+$")
_ENDPOINT_RE = re.compile(r"^[^\s\x00-\x1f\x7f]*$")

_PROFILE_KEYS = {
    "schema",
    "version",
    "threshold",
    "providers",
    "broker",
    "audit",
    "anchor",
    "files",
    "deployment",
    "optional_controls",
}
_THRESHOLD_KEYS = {"k", "n", "min_domains"}
_PROVIDER_KEYS = {
    "id",
    "kind",
    "sandbox_only",
    "in_process",
    "hardware",
    "hardware_verifier",
}
_BROKER_KEYS = {
    "endpoint",
    "transport",
    "authentication",
    "caller_allowlist",
    "pinned_key_fingerprint",
    "host",
    "envelopes_held",
    "unlock_factors_held",
}
_AUDIT_KEYS = {"sink", "reachable", "append_only", "signed"}
_ANCHOR_KEYS = {"endpoint", "host", "reachable", "independent_host", "key_id"}
_FILE_KEYS = {"path", "mode", "private_material"}
_DEPLOYMENT_KEYS = {"mode", "platform", "project_root"}
_TOPOLOGY_KEYS = {"schema", "version", "domain_aliases", "shares"}
_SHARE_KEYS = {
    "share_id",
    "custodian_id",
    "domain",
    "host",
    "provider",
    "unlock_factor_id",
    "envelope",
}
_ENVELOPE_KEYS = {
    "version",
    "kdf",
    "kdf_floor",
    "kdf_ceiling",
    "salt",
    "nonce",
}


class ProductionPolicyError(ValueError):
    """Raised for malformed configuration or an unready production profile."""


@dataclass(frozen=True)
class Threshold:
    k: int
    n: int
    min_domains: int


@dataclass(frozen=True)
class Provider:
    id: str
    kind: str
    sandbox_only: bool
    in_process: bool
    hardware: bool
    hardware_verifier: str | None


@dataclass(frozen=True)
class BrokerConfig:
    endpoint: str
    transport: str
    authentication: str
    caller_allowlist: tuple[str, ...]
    pinned_key_fingerprint: str
    host: str
    envelopes_held: int
    unlock_factors_held: int

    @classmethod
    def from_mapping(cls, value: Any) -> "BrokerConfig":
        return _broker(value)


@dataclass(frozen=True)
class AuditConfig:
    sink: str
    reachable: bool
    append_only: bool
    signed: bool


@dataclass(frozen=True)
class AnchorConfig:
    endpoint: str
    host: str
    reachable: bool
    independent_host: bool
    key_id: str


@dataclass(frozen=True)
class PrivateFile:
    path: str
    mode: str
    private_material: bool


@dataclass(frozen=True)
class DeploymentConfig:
    mode: str
    platform: str
    project_root: str

    @classmethod
    def from_mapping(cls, value: Any) -> "DeploymentConfig":
        return _deployment(value)


@dataclass(frozen=True)
class ProductionProfile:
    schema: str
    version: int
    threshold: Threshold
    providers: tuple[Provider, ...]
    broker: BrokerConfig
    audit: AuditConfig
    anchor: AnchorConfig
    files: tuple[PrivateFile, ...]
    deployment: DeploymentConfig
    optional_controls: tuple[str, ...]

    @classmethod
    def from_mapping(cls, value: Any) -> "ProductionProfile":
        raw = _mapping(value, _PROFILE_KEYS, "profile")
        if raw["schema"] != PROFILE_SCHEMA:
            raise ProductionPolicyError("profile schema is not supported")
        _version(raw["version"], "profile")
        threshold = _threshold(raw["threshold"])
        providers = _providers(raw["providers"])
        broker = BrokerConfig.from_mapping(raw["broker"])
        audit = _audit(raw["audit"])
        anchor = _anchor(raw["anchor"])
        files = _files(raw["files"])
        deployment = DeploymentConfig.from_mapping(raw["deployment"])
        options = raw["optional_controls"]
        if not isinstance(options, list) or len(options) > MAX_OPTIONAL_CONTROLS:
            raise ProductionPolicyError("optional_controls must be a bounded list")
        parsed_options = tuple(_token(item, "optional_control") for item in options)
        if len(set(parsed_options)) != len(parsed_options):
            raise ProductionPolicyError("optional_controls must be unique")
        return cls(
            schema=PROFILE_SCHEMA,
            version=SUPPORTED_VERSION,
            threshold=threshold,
            providers=providers,
            broker=broker,
            audit=audit,
            anchor=anchor,
            files=files,
            deployment=deployment,
            optional_controls=parsed_options,
        )


@dataclass(frozen=True)
class Envelope:
    version: int
    kdf: str
    kdf_floor: int
    kdf_ceiling: int
    salt: str
    nonce: str


@dataclass(frozen=True)
class Share:
    share_id: str
    custodian_id: str
    domain: str
    host: str
    provider: str
    unlock_factor_id: str
    envelope: Envelope


@dataclass(frozen=True)
class Topology:
    schema: str
    version: int
    domain_aliases: tuple[tuple[str, str], ...]
    shares: tuple[Share, ...]

    @classmethod
    def from_mapping(cls, value: Any) -> "Topology":
        raw = _mapping(value, _TOPOLOGY_KEYS, "topology")
        if raw["schema"] != TOPOLOGY_SCHEMA:
            raise ProductionPolicyError("topology schema is not supported")
        _version(raw["version"], "topology")
        aliases_raw = raw["domain_aliases"]
        if not isinstance(aliases_raw, Mapping) or len(aliases_raw) > MAX_ITEMS:
            raise ProductionPolicyError("domain_aliases must be a bounded mapping")
        aliases = []
        for alias, target in aliases_raw.items():
            aliases.append(
                (_token(alias, "domain_alias"), _token(target, "domain_alias_target"))
            )
        shares_raw = raw["shares"]
        if not isinstance(shares_raw, list) or not (1 <= len(shares_raw) <= MAX_ITEMS):
            raise ProductionPolicyError("shares must be a non-empty bounded list")
        shares = tuple(_share(item) for item in shares_raw)
        for field in ("share_id", "custodian_id", "unlock_factor_id"):
            values = [getattr(share, field) for share in shares]
            if len(set(values)) != len(values):
                raise ProductionPolicyError(f"duplicate {field}")
        return cls(
            schema=TOPOLOGY_SCHEMA,
            version=SUPPORTED_VERSION,
            domain_aliases=tuple(aliases),
            shares=shares,
        )


@dataclass(frozen=True)
class ProductionReport:
    ok: bool
    refusals: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "refusals": list(self.refusals)}


def _mapping(value: Any, keys: set[str], name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ProductionPolicyError(f"{name} must be a mapping")
    actual = set(value)
    if actual != keys:
        missing = ",".join(sorted(keys - actual))
        unknown = ",".join(sorted(actual - keys))
        raise ProductionPolicyError(
            f"{name} must have exactly the allowed fields; missing={missing} unknown={unknown}"
        )
    return dict(value)


def _version(value: Any, name: str) -> int:
    if not _is_int(value) or value != SUPPORTED_VERSION:
        raise ProductionPolicyError(f"{name} version must be {SUPPORTED_VERSION}")
    return value


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _int(value: Any, name: str, minimum: int, maximum: int | None = None) -> int:
    if not _is_int(value) or value < minimum or (maximum is not None and value > maximum):
        raise ProductionPolicyError(f"{name} is outside its integer bounds")
    return value


def _bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise ProductionPolicyError(f"{name} must be a boolean")
    return value


def _token(value: Any, name: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) > MAX_TOKEN_LEN
        or not _TOKEN_RE.match(value)
    ):
        raise ProductionPolicyError(f"{name} must be a safe token of bounded length")
    return value


def _text(value: Any, name: str, *, allow_empty: bool) -> str:
    if not isinstance(value, str) or len(value) > MAX_ENDPOINT_LEN:
        raise ProductionPolicyError(f"{name} must be a bounded string")
    if not _ENDPOINT_RE.match(value):
        raise ProductionPolicyError(f"{name} contains control characters or whitespace")
    if not allow_empty and not value:
        raise ProductionPolicyError(f"{name} must not be empty")
    return value


def _path(value: Any, name: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > MAX_PATH_LEN
        or not _PATH_RE.match(value)
        or "//" in value
    ):
        raise ProductionPolicyError(f"{name} must be a normalized absolute path")
    parts = value.split("/")[1:]
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise ProductionPolicyError(f"{name} must be a normalized absolute path")
    return value


def _threshold(value: Any) -> Threshold:
    raw = _mapping(value, _THRESHOLD_KEYS, "threshold")
    k = _int(raw["k"], "threshold.k", 1, MAX_ITEMS)
    n = _int(raw["n"], "threshold.n", 1, MAX_ITEMS)
    min_domains = _int(raw["min_domains"], "threshold.min_domains", 1, MAX_ITEMS)
    if k > n:
        raise ProductionPolicyError("threshold.k must not exceed threshold.n")
    return Threshold(k=k, n=n, min_domains=min_domains)


def _providers(value: Any) -> tuple[Provider, ...]:
    if not isinstance(value, list) or not (1 <= len(value) <= MAX_ITEMS):
        raise ProductionPolicyError("providers must be a non-empty bounded list")
    providers = []
    seen: set[str] = set()
    for item in value:
        raw = _mapping(item, _PROVIDER_KEYS, "provider")
        provider_id = _token(raw["id"], "provider.id")
        if provider_id in seen:
            raise ProductionPolicyError(f"duplicate provider id: {provider_id}")
        seen.add(provider_id)
        kind = _token(raw["kind"], "provider.kind")
        sandbox_only = _bool(raw["sandbox_only"], "provider.sandbox_only")
        in_process = _bool(raw["in_process"], "provider.in_process")
        hardware = _bool(raw["hardware"], "provider.hardware")
        verifier = raw["hardware_verifier"]
        if verifier is not None:
            verifier = _token(verifier, "provider.hardware_verifier")
            if not hardware:
                raise ProductionPolicyError(
                    "provider.hardware_verifier requires hardware=true"
                )
        providers.append(
            Provider(
                id=provider_id,
                kind=kind,
                sandbox_only=sandbox_only,
                in_process=in_process,
                hardware=hardware,
                hardware_verifier=verifier,
            )
        )
    return tuple(providers)


def _broker(value: Any) -> BrokerConfig:
    raw = _mapping(value, _BROKER_KEYS, "broker")
    endpoint = _text(raw["endpoint"], "broker.endpoint", allow_empty=True)
    transport = _token(raw["transport"], "broker.transport")
    authentication = _token(raw["authentication"], "broker.authentication")
    allowlist = raw["caller_allowlist"]
    if not isinstance(allowlist, list) or len(allowlist) > MAX_ITEMS:
        raise ProductionPolicyError("broker.caller_allowlist must be a bounded list")
    callers = tuple(_token(item, "broker.caller") for item in allowlist)
    fingerprint = raw["pinned_key_fingerprint"]
    if not isinstance(fingerprint, str) or len(fingerprint) > 128:
        raise ProductionPolicyError("broker.pinned_key_fingerprint must be a string")
    host = _token(raw["host"], "broker.host")
    envelopes_held = _int(raw["envelopes_held"], "broker.envelopes_held", 0, MAX_ITEMS)
    unlock_held = _int(
        raw["unlock_factors_held"], "broker.unlock_factors_held", 0, MAX_ITEMS
    )
    return BrokerConfig(
        endpoint=endpoint,
        transport=transport,
        authentication=authentication,
        caller_allowlist=callers,
        pinned_key_fingerprint=fingerprint,
        host=host,
        envelopes_held=envelopes_held,
        unlock_factors_held=unlock_held,
    )


def _audit(value: Any) -> AuditConfig:
    raw = _mapping(value, _AUDIT_KEYS, "audit")
    sink = _text(raw["sink"], "audit.sink", allow_empty=True)
    return AuditConfig(
        sink=sink,
        reachable=_bool(raw["reachable"], "audit.reachable"),
        append_only=_bool(raw["append_only"], "audit.append_only"),
        signed=_bool(raw["signed"], "audit.signed"),
    )


def _anchor(value: Any) -> AnchorConfig:
    raw = _mapping(value, _ANCHOR_KEYS, "anchor")
    endpoint = _text(raw["endpoint"], "anchor.endpoint", allow_empty=True)
    key_id = raw["key_id"]
    if not isinstance(key_id, str) or len(key_id) > MAX_TOKEN_LEN:
        raise ProductionPolicyError("anchor.key_id must be a bounded string")
    if key_id and not _TOKEN_RE.match(key_id):
        raise ProductionPolicyError("anchor.key_id must be a safe token")
    return AnchorConfig(
        endpoint=endpoint,
        host=_token(raw["host"], "anchor.host"),
        reachable=_bool(raw["reachable"], "anchor.reachable"),
        independent_host=_bool(raw["independent_host"], "anchor.independent_host"),
        key_id=key_id,
    )


def _files(value: Any) -> tuple[PrivateFile, ...]:
    if not isinstance(value, list) or len(value) > MAX_ITEMS:
        raise ProductionPolicyError("files must be a bounded list")
    files = []
    seen: set[str] = set()
    for item in value:
        raw = _mapping(item, _FILE_KEYS, "file")
        path = _path(raw["path"], "file.path")
        if path in seen:
            raise ProductionPolicyError(f"duplicate file path: {path}")
        seen.add(path)
        mode = raw["mode"]
        if not isinstance(mode, str) or not _MODE_RE.match(mode):
            raise ProductionPolicyError("file.mode must be four octal digits")
        private_material = _bool(raw["private_material"], "file.private_material")
        files.append(
            PrivateFile(path=path, mode=mode, private_material=private_material)
        )
    return tuple(files)


def _deployment(value: Any) -> DeploymentConfig:
    raw = _mapping(value, _DEPLOYMENT_KEYS, "deployment")
    mode = raw["mode"]
    if not isinstance(mode, str) or mode not in DEPLOYMENT_MODES:
        raise ProductionPolicyError("deployment.mode is not supported")
    platform = _token(raw["platform"], "deployment.platform")
    project_root = _path(raw["project_root"], "deployment.project_root")
    return DeploymentConfig(mode=mode, platform=platform, project_root=project_root)


def _share(value: Any) -> Share:
    raw = _mapping(value, _SHARE_KEYS, "share")
    envelope_raw = _mapping(raw["envelope"], _ENVELOPE_KEYS, "envelope")
    version = _int(envelope_raw["version"], "envelope.version", 1, 1000)
    kdf = envelope_raw["kdf"]
    if not isinstance(kdf, str) or kdf not in KDFS:
        raise ProductionPolicyError("envelope.kdf is not supported")
    kdf_floor = _int(
        envelope_raw["kdf_floor"], "envelope.kdf_floor", 1, MAX_KDF_PARAM
    )
    kdf_ceiling = _int(
        envelope_raw["kdf_ceiling"], "envelope.kdf_ceiling", 1, MAX_KDF_PARAM
    )
    if kdf_floor > kdf_ceiling:
        raise ProductionPolicyError("envelope.kdf_floor must not exceed kdf_ceiling")
    salt = envelope_raw["salt"]
    nonce = envelope_raw["nonce"]
    if not isinstance(salt, str) or not _SALT_RE.match(salt):
        raise ProductionPolicyError("envelope.salt must be 32-byte lowercase hex")
    if not isinstance(nonce, str) or not _NONCE_RE.match(nonce):
        raise ProductionPolicyError("envelope.nonce must be 12-byte lowercase hex")
    return Share(
        share_id=_token(raw["share_id"], "share_id"),
        custodian_id=_token(raw["custodian_id"], "custodian_id"),
        domain=_token(raw["domain"], "domain"),
        host=_token(raw["host"], "host"),
        provider=_token(raw["provider"], "provider"),
        unlock_factor_id=_token(raw["unlock_factor_id"], "unlock_factor_id"),
        envelope=Envelope(
            version=version,
            kdf=kdf,
            kdf_floor=kdf_floor,
            kdf_ceiling=kdf_ceiling,
            salt=salt,
            nonce=nonce,
        ),
    )


def _is_under(path: str, root: str) -> bool:
    root = root.rstrip("/")
    return path == root or path.startswith(root + "/")


def _validate_providers(profile: ProductionProfile, refusals: set[str]) -> None:
    for provider in profile.providers:
        normalized_kind = provider.kind.lower().replace("-", "_")
        normalized_id = provider.id.lower().replace("-", "_")
        if provider.sandbox_only or "sandbox" in normalized_kind:
            refusals.add(f"sandbox_provider:{provider.id}")
        if normalized_kind in {
            "local_broker_client",
            "localbrokerclient",
            "local_broker",
            "localbroker",
        } or normalized_id in {
            "local_broker_client",
            "localbrokerclient",
            "local_broker",
            "localbroker",
        }:
            refusals.add(f"local_broker_client:{provider.id}")
        if provider.in_process:
            refusals.add(f"in_process_provider:{provider.id}")
        if provider.hardware:
            if provider.hardware_verifier is None:
                refusals.add(f"hardware_without_verifier:{provider.id}")
            elif provider.hardware_verifier == provider.id:
                refusals.add(f"hardware_verifier_not_independent:{provider.id}")


def _validate_broker(
    broker: BrokerConfig, threshold: Threshold, refusals: set[str]
) -> bool:
    if not broker.endpoint:
        refusals.add("broker_endpoint_missing")
    if broker.transport not in TRANSPORTS:
        refusals.add("unsupported_transport")
    else:
        prefix = "unix://" if broker.transport == "unix" else "tls://"
        rest = broker.endpoint[len(prefix) :] if broker.endpoint.startswith(prefix) else ""
        if not broker.endpoint.startswith(prefix) or len(broker.endpoint) <= len(prefix):
            refusals.add("broker_endpoint_transport_mismatch")
        elif broker.transport == "unix" and not rest.startswith("/"):
            refusals.add("broker_endpoint_invalid")
        elif broker.transport == "tls" and not rest.strip("/"):
            refusals.add("broker_endpoint_invalid")
        if broker.authentication not in AUTH_BY_TRANSPORT[broker.transport]:
            refusals.add("broker_unauthenticated")
    if not broker.caller_allowlist:
        refusals.add("empty_caller_allowlist")
    seen: set[str] = set()
    for caller in broker.caller_allowlist:
        if caller in seen:
            refusals.add(f"duplicate_caller:{caller}")
        seen.add(caller)
    if not _HEX64_RE.match(broker.pinned_key_fingerprint):
        refusals.add("unpinned_broker_key")
    if broker.envelopes_held >= threshold.k:
        refusals.add(f"broker_holds_k_envelopes:{broker.envelopes_held}")
    if broker.unlock_factors_held >= threshold.k:
        refusals.add(f"broker_holds_k_unlock_factors:{broker.unlock_factors_held}")
    return True


def _validate_topology(
    profile: ProductionProfile,
    topology: Topology,
    broker: BrokerConfig,
    deployment: DeploymentConfig,
    refusals: set[str],
) -> None:
    threshold = profile.threshold
    if len(topology.shares) != threshold.n:
        refusals.add("share_count_mismatch")
    aliases = dict(topology.domain_aliases)
    for alias, target in aliases.items():
        if alias == target:
            refusals.add(f"self_domain_alias:{alias}")
        if target in aliases:
            refusals.add(f"chained_domain_alias:{alias}")

    provider_ids = {provider.id for provider in profile.providers}
    domain_hosts: dict[str, set[str]] = {}
    host_domains: dict[str, set[str]] = {}
    host_envelopes: dict[str, int] = {}
    host_unlocks: dict[str, set[str]] = {}
    provider_envelopes: dict[str, int] = {}
    provider_unlocks: dict[str, set[str]] = {}
    salts: set[str] = set()
    nonces: set[str] = set()
    for share in topology.shares:
        if share.provider not in provider_ids:
            refusals.add(f"unknown_provider:{share.provider}")
        canonical = aliases.get(share.domain, share.domain)
        domain_hosts.setdefault(canonical, set()).add(share.host)
        host_domains.setdefault(share.host, set()).add(canonical)
        host_envelopes[share.host] = host_envelopes.get(share.host, 0) + 1
        host_unlocks.setdefault(share.host, set()).add(share.unlock_factor_id)
        provider_envelopes[share.provider] = provider_envelopes.get(share.provider, 0) + 1
        provider_unlocks.setdefault(share.provider, set()).add(share.unlock_factor_id)
        if share.envelope.salt in salts:
            refusals.add(f"duplicate_salt:{share.share_id}")
        salts.add(share.envelope.salt)
        if share.envelope.nonce in nonces:
            refusals.add(f"duplicate_nonce:{share.share_id}")
        nonces.add(share.envelope.nonce)

    for domain, hosts in domain_hosts.items():
        if len(hosts) > 1:
            refusals.add(f"domain_spans_hosts:{domain}")
    for host, domains in host_domains.items():
        if len(domains) > 1:
            refusals.add(f"host_shared_between_domains:{host}")
    effective_domains = set(domain_hosts)
    effective_hosts = set(host_domains)
    need_domains = max(threshold.k, threshold.min_domains)
    if len(effective_domains) < need_domains:
        refusals.add(f"insufficient_domains:{len(effective_domains)}<{need_domains}")
    if len(effective_hosts) < need_domains:
        refusals.add(f"insufficient_hosts:{len(effective_hosts)}<{need_domains}")
    for host, count in host_envelopes.items():
        if count >= threshold.k:
            refusals.add(f"host_holds_k_envelopes:{host}")
    for host, unlock_ids in host_unlocks.items():
        if len(unlock_ids) >= threshold.k:
            refusals.add(f"host_holds_k_unlock_factors:{host}")
    for provider, count in provider_envelopes.items():
        if count >= threshold.k:
            refusals.add(f"provider_holds_k_envelopes:{provider}")
    for provider, unlock_ids in provider_unlocks.items():
        if len(unlock_ids) >= threshold.k:
            refusals.add(f"provider_holds_k_unlock_factors:{provider}")
    if broker.host in effective_hosts:
        refusals.add(f"broker_on_custodian_host:{broker.host}")
    if profile.anchor.host in effective_hosts:
        refusals.add(f"anchor_on_custodian_host:{profile.anchor.host}")
    if profile.anchor.host == broker.host:
        refusals.add(f"anchor_on_broker_host:{broker.host}")

    for item in profile.files:
        if not item.private_material:
            continue
        if item.mode not in PRIVATE_FILE_MODES:
            refusals.add(f"private_file_permissions:{item.path}")
        if _is_under(item.path, deployment.project_root):
            refusals.add(f"private_file_in_project_tree:{item.path}")


def _secure_endpoint_valid(endpoint: str, schemes: tuple[str, ...]) -> bool:
    try:
        parsed = urlsplit(endpoint)
    except ValueError:
        return False
    if parsed.scheme not in schemes:
        return False
    if parsed.scheme == "unix":
        return not parsed.netloc and parsed.path.startswith("/") and len(parsed.path) > 1
    return bool(parsed.netloc)


def _validate_audit_anchor(
    profile: ProductionProfile, refusals: set[str]
) -> None:
    audit = profile.audit
    if not audit.sink:
        refusals.add("audit_sink_missing")
    elif not audit.sink.startswith(("https://", "tls://", "unix://")):
        refusals.add("audit_sink_insecure")
    elif not _secure_endpoint_valid(audit.sink, ("https", "tls", "unix")):
        refusals.add("audit_sink_invalid")
    if not audit.reachable:
        refusals.add("audit_unreachable")
    if not audit.append_only:
        refusals.add("audit_not_append_only")
    if not audit.signed:
        refusals.add("audit_not_signed")
    anchor = profile.anchor
    if not anchor.endpoint:
        refusals.add("anchor_endpoint_missing")
    elif not anchor.endpoint.startswith(("tls://", "https://")):
        refusals.add("anchor_endpoint_insecure")
    elif not _secure_endpoint_valid(anchor.endpoint, ("tls", "https")):
        refusals.add("anchor_endpoint_invalid")
    if not anchor.reachable:
        refusals.add("anchor_unreachable")
    if not anchor.independent_host:
        refusals.add("anchor_not_independent")
    if not anchor.key_id:
        refusals.add("anchor_key_missing")


def _coerce_profile(value: Any) -> ProductionProfile:
    if isinstance(value, ProductionProfile):
        return value
    return ProductionProfile.from_mapping(value)


def _coerce_topology(value: Any) -> Topology:
    if isinstance(value, Topology):
        return value
    return Topology.from_mapping(value)


def validate_production_profile(
    profile: Any,
    topology: Any,
    broker: Any | None = None,
    deployment: Any | None = None,
) -> ProductionReport:
    parsed_profile = _coerce_profile(profile)
    parsed_topology = _coerce_topology(topology)
    if broker is None:
        parsed_broker = parsed_profile.broker
    elif isinstance(broker, BrokerConfig):
        parsed_broker = broker
    else:
        parsed_broker = BrokerConfig.from_mapping(broker)
    if deployment is None:
        parsed_deployment = parsed_profile.deployment
    elif isinstance(deployment, DeploymentConfig):
        parsed_deployment = deployment
    else:
        parsed_deployment = DeploymentConfig.from_mapping(deployment)

    refusals: set[str] = set()
    threshold = parsed_profile.threshold
    if threshold.min_domains < threshold.k:
        refusals.add("min_domains_below_threshold")
    if threshold.min_domains > threshold.n:
        refusals.add("min_domains_above_n")
    _validate_providers(parsed_profile, refusals)
    _validate_broker(parsed_broker, threshold, refusals)
    _validate_audit_anchor(parsed_profile, refusals)
    _validate_topology(
        parsed_profile, parsed_topology, parsed_broker, parsed_deployment, refusals
    )
    if parsed_deployment.mode == DIAGNOSTIC_MODE:
        refusals.add("diagnostic_only")
    if parsed_deployment.platform != "linux":
        refusals.add("unsupported_platform")
    return ProductionReport(ok=not refusals, refusals=tuple(sorted(refusals)))


def assert_production_ready(
    profile: Any,
    topology: Any,
    broker: Any | None = None,
    deployment: Any | None = None,
) -> None:
    report = validate_production_profile(profile, topology, broker, deployment)
    if not report.ok:
        raise ProductionPolicyError(
            "production profile refused: " + ", ".join(report.refusals)
        )


def _emit(payload: dict[str, Any], *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, sort_keys=True))
    elif payload["ok"]:
        print("production profile ready")
    else:
        print("production profile refused: " + "; ".join(payload["refusals"]))


def _error_payload(message: str) -> dict[str, Any]:
    return {"ok": False, "refusals": [f"input_error:{message}"]}


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ProductionPolicyError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> Any:
    raise ProductionPolicyError(f"invalid JSON constant: {value}")


def _load_json(path: str) -> Any:
    with open(path, encoding="utf-8") as handle:
        return json.load(
            handle,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_json_constant,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bubble-production-check")
    parser.add_argument("--profile")
    parser.add_argument("--topology")
    parser.add_argument("--broker")
    parser.add_argument("--deployment")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if not args.profile or not args.topology:
        _emit(
            _error_payload("--profile and --topology are required"),
            as_json=args.json,
        )
        return 2
    try:
        profile = _load_json(args.profile)
        topology = _load_json(args.topology)
        broker = None
        deployment = None
        if args.broker:
            broker = _load_json(args.broker)
        if args.deployment:
            deployment = _load_json(args.deployment)
        report = validate_production_profile(profile, topology, broker, deployment)
    except (OSError, json.JSONDecodeError, ProductionPolicyError) as exc:
        _emit(_error_payload(str(exc)), as_json=args.json)
        return 2
    _emit(report.to_dict(), as_json=args.json)
    return 0 if report.ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
