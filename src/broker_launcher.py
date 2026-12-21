# SPDX-License-Identifier: Apache-2.0
"""Reference broker launcher configuration helpers."""
from __future__ import annotations

from dataclasses import dataclass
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
    max_request_bytes: int = 65536
    memlock: bool = True

    def __repr__(self) -> str:
        return "BrokerConfig(<paths, key material and environment hidden>)"


def parse_config(environ) -> BrokerConfig:
    if not isinstance(environ, dict):
        raise LauncherError("environment must be a mapping")
    for name in _REQUIRED:
        value = environ.get(name)
        if type(value) is not str or not value.strip():
            raise LauncherError(f"missing configuration: {name}")
    try:
        uid = int(environ["BUBBLE_BROKER_ALLOWED_UID"])
        max_bytes = int(environ.get("BUBBLE_BROKER_MAX_REQUEST_BYTES", "65536"))
    except (TypeError, ValueError):
        raise LauncherError("invalid numeric configuration") from None
    if uid < 0 or max_bytes <= 0 or max_bytes > 65536:
        raise LauncherError("invalid UID or request bound")
    memlock = environ.get("BUBBLE_BROKER_MEMLOCK", "1") not in ("0", "false", "False")
    return BrokerConfig(
        key_file=environ["BUBBLE_BROKER_KEY_FILE"].strip(),
        state_path=environ["BUBBLE_BROKER_STATE"].strip(),
        audit_path=environ["BUBBLE_BROKER_AUDIT"].strip(),
        socket_path=environ["BUBBLE_BROKER_SOCKET"].strip(),
        allowed_uid=uid,
        callers_file=environ["BUBBLE_BROKER_CALLERS_FILE"].strip(),
        max_request_bytes=max_bytes,
        memlock=memlock,
    )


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
            }
            or type(item["operations"]) is not list
            or type(item["algorithms"]) is not list
            or not all(type(x) is str for x in item["operations"])
            or not all(type(x) is str for x in item["algorithms"])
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
            )
        except (TypeError, ValueError, KeyError, CryptoError, BrokerPolicyError):
            raise LauncherError("caller entry is invalid") from None
        if policy.caller_id in result:
            raise LauncherError("duplicate caller_id")
        result[policy.caller_id] = policy
    return result
