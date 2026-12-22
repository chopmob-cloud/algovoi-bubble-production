# SPDX-License-Identifier: Apache-2.0
"""Reference witness launcher configuration and process entrypoint."""
from __future__ import annotations

from dataclasses import dataclass
import os
import signal
import threading

import key_store
from witness import Witness
from witness_service import WitnessTLSServer

_REQUIRED = (
    "BUBBLE_WITNESS_KEY_FILE",
    "BUBBLE_WITNESS_STATE_PATH",
    "BUBBLE_WITNESS_HOST",
    "BUBBLE_WITNESS_BROKER_HOST",
    "BUBBLE_WITNESS_BIND_HOST",
    "BUBBLE_WITNESS_PORT",
    "BUBBLE_WITNESS_CERTFILE",
    "BUBBLE_WITNESS_KEYFILE",
    "BUBBLE_WITNESS_CLIENT_CA_FILE",
    "BUBBLE_WITNESS_ALLOWED_CALLERS",
    "BUBBLE_WITNESS_STREAM_GRANTS",
)


class LauncherError(ValueError):
    """Raised for invalid launcher configuration."""


@dataclass(frozen=True)
class WitnessConfig:
    key_file: str
    state_path: str
    host: str
    broker_host: str
    bind_host: str
    port: int
    certfile: str
    keyfile: str
    client_ca_file: str
    allowed_callers: tuple[str, ...]
    stream_grants: tuple[tuple[str, tuple[str, ...]], ...] = ()
    key_id: str = "witness-1"
    request_timeout: float = 5.0
    max_connections: int = 16
    memlock: bool = True
    metrics_host: str = ""
    metrics_port: int = 0

    def __repr__(self) -> str:
        return "WitnessConfig(<paths, key material and environment hidden>)"


def parse_config(environ) -> WitnessConfig:
    if not isinstance(environ, dict):
        raise LauncherError("environment must be a mapping")
    for name in _REQUIRED:
        value = environ.get(name)
        if type(value) is not str or not value.strip():
            raise LauncherError(f"missing configuration: {name}")
    try:
        port = int(environ["BUBBLE_WITNESS_PORT"])
        timeout = float(environ.get("BUBBLE_WITNESS_REQUEST_TIMEOUT", "5.0"))
        max_conn = int(environ.get("BUBBLE_WITNESS_MAX_CONNECTIONS", "16"))
        memlock = environ.get("BUBBLE_WITNESS_MEMLOCK", "1") not in ("0", "false", "False")
    except (TypeError, ValueError):
        raise LauncherError("invalid numeric configuration") from None
    metrics_host = environ.get("BUBBLE_WITNESS_METRICS_HOST", "").strip()
    metrics_port_text = environ.get("BUBBLE_WITNESS_METRICS_PORT", "").strip()
    metrics_port = 0
    if metrics_host or metrics_port_text:
        if not metrics_host or not metrics_port_text:
            raise LauncherError("metrics host and port must be set together")
        if not (metrics_port_text.isascii() and metrics_port_text.isdigit()):
            raise LauncherError("metrics port must be numeric")
        metrics_port = int(metrics_port_text)
        if not (1 <= metrics_port <= 65535):
            raise LauncherError("metrics port out of range")
    callers_raw = environ["BUBBLE_WITNESS_ALLOWED_CALLERS"]
    callers = tuple(part.strip() for part in callers_raw.split(",") if part.strip())
    if not callers:
        raise LauncherError("allowed callers must not be empty")
    grants_raw = environ["BUBBLE_WITNESS_STREAM_GRANTS"]
    grants: dict[str, list[str]] = {}
    for pair in (part.strip() for part in grants_raw.split(",") if part.strip()):
        if ":" not in pair:
            raise LauncherError("stream grants must be caller:stream pairs")
        caller, stream = (part.strip() for part in pair.split(":", 1))
        if not caller or not stream or caller not in callers:
            raise LauncherError("stream grant names an unknown caller or stream")
        bucket = grants.setdefault(caller, [])
        if stream not in bucket:
            bucket.append(stream)
    if not grants:
        raise LauncherError("stream grants must not be empty")
    return WitnessConfig(
        stream_grants=tuple((caller, tuple(grants[caller])) for caller in sorted(grants)),
        key_file=environ["BUBBLE_WITNESS_KEY_FILE"].strip(),
        state_path=environ["BUBBLE_WITNESS_STATE_PATH"].strip(),
        host=environ["BUBBLE_WITNESS_HOST"].strip(),
        broker_host=environ["BUBBLE_WITNESS_BROKER_HOST"].strip(),
        bind_host=environ["BUBBLE_WITNESS_BIND_HOST"].strip(),
        port=port,
        certfile=environ["BUBBLE_WITNESS_CERTFILE"].strip(),
        keyfile=environ["BUBBLE_WITNESS_KEYFILE"].strip(),
        client_ca_file=environ["BUBBLE_WITNESS_CLIENT_CA_FILE"].strip(),
        allowed_callers=callers,
        key_id=environ.get("BUBBLE_WITNESS_KEY_ID", "witness-1").strip() or "witness-1",
        request_timeout=timeout,
        max_connections=max_conn,
        memlock=memlock,
        metrics_host=metrics_host,
        metrics_port=metrics_port,
    )


def lock_memory() -> None:
    if os.name != "posix":
        return
    try:
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        # MCL_CURRENT|MCL_FUTURE = 1|2
        if libc.mlockall(3) != 0:
            raise OSError(ctypes.get_errno(), "mlockall refused")
    except Exception:
        raise LauncherError("memory locking failed; refusing to start") from None


def build(config: WitnessConfig, metrics=None) -> WitnessTLSServer:
    from production_metrics import ProductionMetrics

    if metrics is None:
        metrics = ProductionMetrics()
    if not isinstance(metrics, ProductionMetrics):
        raise LauncherError("metrics must be a ProductionMetrics")
    keypair = key_store.load_hybrid_keypair(config.key_file)
    witness = Witness(
        keypair,
        config.state_path,
        host=config.host,
        broker_host=config.broker_host,
        key_id=config.key_id,
        metrics=metrics,
    )
    server = WitnessTLSServer(
        witness,
        config.bind_host,
        config.port,
        certfile=config.certfile,
        keyfile=config.keyfile,
        client_ca_file=config.client_ca_file,
        allowed_callers=config.allowed_callers,
        stream_grants={caller: streams for caller, streams in config.stream_grants},
        request_timeout=config.request_timeout,
        max_connections=config.max_connections,
    )
    server.metrics = metrics
    return server


def main(environ=None) -> int:
    import json

    try:
        return _main(environ)
    except LauncherError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, sort_keys=True))
        return 2
    except Exception:
        print(json.dumps({"ok": False, "error": "witness startup failed"}, sort_keys=True))
        return 3


def _main(environ=None) -> int:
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
