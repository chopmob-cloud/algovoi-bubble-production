# SPDX-License-Identifier: Apache-2.0
"""Reference broker launcher configuration helpers."""
from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path

from broker_service import CallerPolicy, BrokerPolicyError
from production_common import HybridPublicKey, CryptoError

_REQUIRED = (
    "BUBBLE_BROKER_KEY_FILE",
    "BUBBLE_BROKER_STATE",
    "BUBBLE_BROKER_AUDIT",
    "BUBBLE_BROKER_SOCKET",
    "BUBBLE_BROKER_ALLOWED_UID",
    "BUBBLE_BROKER_CALLERS_FILE",
    "BUBBLE_WITNESS_ENDPOINT",
    "BUBBLE_WITNESS_CA_FILE",
    "BUBBLE_WITNESS_CERTFILE",
    "BUBBLE_WITNESS_KEYFILE",
    "BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE",
)


class LauncherError(ValueError):
    """Raised for invalid broker launcher configuration."""


@dataclass(frozen=True)
class BrokerConfig:
    key_file: str
    state_path: str
    audit_path: str
    socket_path: str
    allowed_uid: int
    callers_file: str
    witness_host: str
    witness_port: int
    witness_server_name: str
    witness_ca_file: str
    witness_certfile: str
    witness_keyfile: str
    witness_anchor_file: str
    caller_id: str = "bubble-broker"
    max_request_bytes: int = 65536
    memlock: bool = True
    metrics_host: str = ""
    metrics_port: int = 0

    def __repr__(self) -> str:
        return "BrokerConfig(<paths, key material and environment hidden>)"


def parse_config(environ) -> BrokerConfig:
    if not isinstance(environ, dict):
        raise LauncherError("environment must be a mapping")
    for name in _REQUIRED:
        value = environ.get(name)
        if type(value) is not str or not value.strip():
            raise LauncherError(f"missing configuration: {name}")
    if any(
        key.startswith("BUBBLE_BROKER_PKCS11_")
        or key == "BUBBLE_BROKER_SIGNER_BACKEND"
        for key in environ
        if (environ.get(key) or "").strip()
    ):
        raise LauncherError("signer backend configuration is not wired in this launcher")
    try:
        uid = int(environ["BUBBLE_BROKER_ALLOWED_UID"])
        max_bytes = int(environ.get("BUBBLE_BROKER_MAX_REQUEST_BYTES", "65536"))
    except (TypeError, ValueError):
        raise LauncherError("invalid numeric configuration") from None
    if uid < 0 or max_bytes <= 0 or max_bytes > 65536:
        raise LauncherError("invalid UID or request bound")
    endpoint = environ["BUBBLE_WITNESS_ENDPOINT"].strip()
    if any(ch.isspace() for ch in endpoint) or not endpoint:
        raise LauncherError("witness endpoint must not contain whitespace")
    if endpoint.startswith("["):
        host, sep, rest = endpoint[1:].partition("]")
        if not sep or not rest.startswith(":"):
            raise LauncherError("witness endpoint must be host:port")
        port_text = rest[1:]
        if not host or ":" not in host:
            raise LauncherError("bracketed endpoint must be an IPv6 address")
    else:
        host, sep, port_text = endpoint.rpartition(":")
        if not sep or not host or ":" in host or "[" in host or "]" in host:
            raise LauncherError("witness endpoint must be host:port")
    if not (port_text.isascii() and port_text.isdigit()):
        raise LauncherError("witness endpoint must be host:port")
    wport = int(port_text)
    if not (1 <= wport <= 65535):
        raise LauncherError("witness port out of range")
    if host in ("*", "0.0.0.0", "::"):
        raise LauncherError("wildcard witness endpoints are not allowed")
    if endpoint.startswith("["):
        try:
            addr = ipaddress.IPv6Address(host)
        except ValueError:
            raise LauncherError("bracketed endpoint must be an IPv6 address") from None
        if addr.is_unspecified or (
            addr.ipv4_mapped is not None and addr.ipv4_mapped.is_unspecified
        ):
            raise LauncherError("wildcard witness endpoints are not allowed")
        host = str(addr)
    else:
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            if addr.is_unspecified:
                raise LauncherError("wildcard witness endpoints are not allowed")
            host = str(addr)
    if any(ch.isspace() for ch in host):
        raise LauncherError("witness host must not contain whitespace")
    server_name = environ.get("BUBBLE_WITNESS_SERVER_NAME", host).strip() or host
    caller_id = environ.get("BUBBLE_BROKER_CALLER_ID", "bubble-broker").strip()
    if not caller_id:
        raise LauncherError("caller id must not be empty")
    metrics_host = environ.get("BUBBLE_BROKER_METRICS_HOST", "").strip()
    metrics_port_text = environ.get("BUBBLE_BROKER_METRICS_PORT", "").strip()
    metrics_port = 0
    if metrics_host or metrics_port_text:
        if not metrics_host or not metrics_port_text:
            raise LauncherError("metrics host and port must be set together")
        if not (metrics_port_text.isascii() and metrics_port_text.isdigit()):
            raise LauncherError("metrics port must be numeric")
        metrics_port = int(metrics_port_text)
        if not (1 <= metrics_port <= 65535):
            raise LauncherError("metrics port out of range")
    memlock = environ.get("BUBBLE_BROKER_MEMLOCK", "1") not in ("0", "false", "False")
    return BrokerConfig(
        key_file=environ["BUBBLE_BROKER_KEY_FILE"].strip(),
        state_path=environ["BUBBLE_BROKER_STATE"].strip(),
        audit_path=environ["BUBBLE_BROKER_AUDIT"].strip(),
        socket_path=environ["BUBBLE_BROKER_SOCKET"].strip(),
        allowed_uid=uid,
        callers_file=environ["BUBBLE_BROKER_CALLERS_FILE"].strip(),
        witness_host=host,
        witness_port=wport,
        witness_server_name=server_name,
        witness_ca_file=environ["BUBBLE_WITNESS_CA_FILE"].strip(),
        witness_certfile=environ["BUBBLE_WITNESS_CERTFILE"].strip(),
        witness_keyfile=environ["BUBBLE_WITNESS_KEYFILE"].strip(),
        witness_anchor_file=environ["BUBBLE_WITNESS_ANCHOR_PUBLIC_FILE"].strip(),
        caller_id=caller_id,
        max_request_bytes=max_bytes,
        memlock=memlock,
        metrics_host=metrics_host,
        metrics_port=metrics_port,
    )


def load_anchor_public(path: str) -> HybridPublicKey:
    target = Path(path)
    if target.is_symlink() or not target.is_file():
        raise LauncherError("anchor public file is missing or unsafe")
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or set(raw) != {
            "schema",
            "classical_public_hex",
            "pqc_public_hex",
        }:
            raise LauncherError("anchor public file has unexpected fields")
        if raw["schema"] != "bubble-production-anchor-public-v1":
            raise LauncherError("anchor public file schema is not supported")
        return HybridPublicKey(
            bytes.fromhex(raw["classical_public_hex"]),
            bytes.fromhex(raw["pqc_public_hex"]),
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError, KeyError):
        raise LauncherError("anchor public file is invalid") from None


def build(config: BrokerConfig, metrics=None):
    import key_store
    from audit_log import AuditLog
    from broker_service import BrokerEngine, BrokerUnixServer
    from production_metrics import ProductionMetrics
    from witness_client import WitnessClient

    if metrics is None:
        metrics = ProductionMetrics()
    if not isinstance(metrics, ProductionMetrics):
        raise LauncherError("metrics must be a ProductionMetrics")
    keypair = key_store.load_hybrid_keypair(config.key_file)
    callers = load_callers(config.callers_file)
    anchor_public = load_anchor_public(config.witness_anchor_file)
    client = WitnessClient(
        config.witness_host,
        config.witness_port,
        server_name=config.witness_server_name,
        ca_file=config.witness_ca_file,
        certfile=config.witness_certfile,
        keyfile=config.witness_keyfile,
        anchor_public=anchor_public,
        caller_id=config.caller_id,
    )
    audit = AuditLog(
        config.audit_path,
        keypair,
        anchor=client.anchor,
        anchor_public=anchor_public,
        metrics=metrics,
    )
    engine = BrokerEngine(
        keypair,
        callers,
        audit=audit,
        state_path=config.state_path,
        metrics=metrics,
    )
    server = BrokerUnixServer(
        engine,
        config.socket_path,
        allowed_uids=frozenset({config.allowed_uid}),
        max_request_bytes=config.max_request_bytes,
    )
    server.metrics = metrics
    return server


def main(environ=None) -> int:
    import json
    import sys

    try:
        return _main(environ)
    except LauncherError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        return 2
    except Exception:
        print(json.dumps({"ok": False, "error": "broker startup failed"}, sort_keys=True))
        return 3


def _main(environ=None) -> int:
    import os
    import signal
    import threading

    from witness_launcher import lock_memory

    config = parse_config(dict(os.environ if environ is None else environ))
    if config.memlock:
        lock_memory()
    server = build(config)
    stop = threading.Event()
    metrics_server = None
    if config.metrics_host:
        from metrics_http import MetricsHTTPServer

        metrics_server = MetricsHTTPServer(
            server.metrics, config.metrics_host, config.metrics_port
        )
        metrics_server.start()

    def _stop(signum, frame):
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        server.start()
        while not stop.wait(1.0):
            pass
    finally:
        try:
            server.stop()
        finally:
            if metrics_server is not None:
                metrics_server.stop()
    return 0


def load_callers(path: str) -> dict[str, CallerPolicy]:
    target = Path(path)
    if target.is_symlink() or not target.is_file():
        raise LauncherError("callers file is missing or unsafe")
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise LauncherError("callers file is unreadable or malformed") from None
    if not isinstance(raw, dict) or set(raw) != {"schema", "callers"}:
        raise LauncherError("callers file has unexpected fields")
    if raw.get("schema") != "bubble-production-callers-v1":
        raise LauncherError("callers file schema is not supported")
    callers = raw.get("callers")
    if not isinstance(callers, list) or not callers:
        raise LauncherError("callers must be a non-empty list")
    result: dict[str, CallerPolicy] = {}
    for item in callers:
        if (
            not isinstance(item, dict)
            or set(item)
            != {
                "caller_id",
                "classical_public_hex",
                "pqc_public_hex",
                "operations",
                "algorithms",
                "key_ids",
            }
            or type(item["operations"]) is not list
            or type(item["algorithms"]) is not list
            or type(item["key_ids"]) is not list
            or not all(type(x) is str for x in item["operations"])
            or not all(type(x) is str for x in item["algorithms"])
            or not all(type(x) is str for x in item["key_ids"])
        ):
            raise LauncherError("caller entry has unexpected fields")
        try:
            classical = bytes.fromhex(item["classical_public_hex"])
            pqc = bytes.fromhex(item["pqc_public_hex"])
            public = HybridPublicKey(classical, pqc)
            policy = CallerPolicy(
                caller_id=item["caller_id"],
                public_key=public,
                operations=tuple(item["operations"]),
                algorithms=tuple(item["algorithms"]),
                key_ids=tuple(item["key_ids"]),
            )
        except (TypeError, ValueError, KeyError, CryptoError, BrokerPolicyError):
            raise LauncherError("caller entry is invalid") from None
        if policy.caller_id in result:
            raise LauncherError("duplicate caller_id")
        result[policy.caller_id] = policy
    return result
