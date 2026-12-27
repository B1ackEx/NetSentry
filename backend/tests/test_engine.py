import socket
import threading

import pytest

from app.engine import EngineError, run_scan


def test_open_port_and_banner():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()

    def serve():
        connection, _ = server.accept()
        with connection:
            connection.sendall(b"TEST-BANNER\r\n")

    threading.Thread(target=serve, daemon=True).start()
    port = server.getsockname()[1]
    host = run_scan("127.0.0.1", str(port), banners=True)["hosts"][0]
    server.close()
    assert host["open_ports"] == [{"port": port, "banner": "TEST-BANNER"}]


def test_closed_port():
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))  # reserved but not listening
        port = unused.getsockname()[1]
        host = run_scan("127.0.0.1", str(port))["hosts"][0]
    assert host["closed"] == 1 and host["open_ports"] == []


def test_public_target_is_refused():
    with pytest.raises(EngineError):
        run_scan("8.8.8.8", "80")
