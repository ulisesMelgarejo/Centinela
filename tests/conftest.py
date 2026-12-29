"""Ayudantes compartidos para las pruebas de Centinela."""
from __future__ import annotations

import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from centinela.safety.roe import create_roe

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
if str(EXAMPLES) not in sys.path:
    sys.path.insert(0, str(EXAMPLES))

from demo_target import DemoHandler  # noqa: E402


def make_roe(tmp_path: Path, cidrs=("127.0.0.0/8",), ports: str = "", rate: float = 500.0):
    today = __import__("datetime").date.today()
    return create_roe(
        tmp_path / "roe.yaml",
        project="test", operator="tester", authorized_by="owner",
        valid_from=today.isoformat(),
        valid_until=(today.replace(year=today.year + 1)).isoformat(),
        allowed_cidrs=list(cidrs),
        allowed_ports=ports,
        max_rate_pps=rate,
    )


@pytest.fixture()
def demo_http_server():
    """Servidor HTTP de práctica (mismo contenido que examples/demo_target.py)."""
    httpd = HTTPServer(("127.0.0.1", 0), DemoHandler)
    thread = __import__("threading").Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[0], httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture()
def ssh_banner_server():
    """Servidor TCP que saluda con un banner tipo OpenSSH 4.7 (Metasploitable 2)."""
    import socket
    import threading

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def serve():
        try:
            while True:
                conn, _ = srv.accept()
                conn.sendall(b"SSH-2.0-OpenSSH_4.7p1 Debian-8ubuntu1\r\n")
                conn.close()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    yield srv.getsockname()[0], srv.getsockname()[1]
    srv.close()
