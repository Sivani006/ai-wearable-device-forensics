"""Native Windows Desktop Application Entrypoint (PyWebView + embedded FastAPI)."""

import socket
import sys
import threading
import time
import urllib.request

import uvicorn
import webview

from app.main import app


def _find_free_port(preferred: int = 18420) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if sock.connect_ex(("127.0.0.1", preferred)) != 0:
            return preferred
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_backend(port: int, timeout_sec: float = 20.0) -> bool:
    url = f"http://127.0.0.1:{port}/api/health"
    deadline = time.monotonic() + timeout_sec
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def main() -> None:
    port = _find_free_port()

    # log_config=None avoids uvicorn formatter errors when --windowed sets stdout/stderr to None
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        log_config=None,
    )
    server = uvicorn.Server(config)
    server_thread = threading.Thread(target=server.run, daemon=True)
    server_thread.start()

    if not _wait_for_backend(port):
        sys.exit(1)

    webview.settings["ALLOW_DOWNLOADS"] = True

    window = webview.create_window(
        title="WearForensics AI — Wearable Device Forensics & Anomaly Detection",
        url=f"http://127.0.0.1:{port}",
        width=1380,
        height=880,
        min_size=(1024, 680),
        background_color="#060913",
    )

    def _on_closed():
        server.should_exit = True

    window.events.closed += _on_closed
    webview.start(gui="edgechromium")


if __name__ == "__main__":
    main()
