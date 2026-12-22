# SPDX-License-Identifier: Apache-2.0
"""Read-only bounded Prometheus metrics HTTP endpoint for Stage 4."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading

from production_metrics import ProductionMetrics

MAX_PATH = 128
MAX_CONNECTIONS = 64
SOCKET_TIMEOUT = 5.0


class _BoundedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, address, handler, max_connections: int):
        self._slots = threading.BoundedSemaphore(max_connections)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class MetricsHTTPServer:
    """Serve only GET /metrics; bind to an operator-supplied address."""

    def __init__(
        self,
        metrics: ProductionMetrics,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        max_connections: int = MAX_CONNECTIONS,
    ) -> None:
        if not isinstance(metrics, ProductionMetrics):
            raise ValueError("metrics must be ProductionMetrics")
        if type(host) is not str or not host:
            raise ValueError("host must be a non-empty string")
        if type(port) is not int or isinstance(port, bool) or not (0 <= port <= 65535):
            raise ValueError("port must be 0..65535")
        if type(max_connections) is not int or isinstance(max_connections, bool) or max_connections < 1:
            raise ValueError("max_connections must be a positive int")
        self._metrics = metrics
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "bubble-metrics"
            sys_version = ""
            timeout = SOCKET_TIMEOUT

            def version_string(self):
                return "bubble-metrics"

            def log_message(self, format, *args):  # noqa: A002
                return

            def _send(
                self,
                code: int,
                body: bytes,
                content_type: str,
                *,
                allow: bool = False,
            ) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                if allow:
                    self.send_header("Allow", "GET, HEAD")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                if len(self.path) > MAX_PATH or self.path != "/metrics":
                    self._send(404, b"not found\n", "text/plain; charset=utf-8")
                    return
                body = owner._metrics.render_prometheus().encode("utf-8")
                self._send(200, body, "text/plain; version=0.0.4; charset=utf-8")

            def do_HEAD(self):  # noqa: N802
                self.do_GET()

            def _refuse(self):
                self._send(
                    405,
                    b"method not allowed\n",
                    "text/plain; charset=utf-8",
                    allow=True,
                )

            do_POST = _refuse
            do_PUT = _refuse
            do_DELETE = _refuse
            do_PATCH = _refuse

        self._httpd = _BoundedHTTPServer((host, port), Handler, max_connections)
        self._httpd.daemon_threads = True
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        host, port = self._httpd.server_address[:2]
        return str(host), int(port)

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("metrics server already started")
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        if self._thread is None:
            return
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)
        self._thread = None
