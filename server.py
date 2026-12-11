#!/usr/bin/env python3
"""Minimal HTTPS photo receiver with terminal QR code and remote shutter."""

from __future__ import annotations

import argparse
import datetime
import hmac
import json
import os
import queue
import secrets
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

BASE_DIR = Path(__file__).resolve().parent
INDEX_HTML = BASE_DIR / "index.html"
CERT_DIR = BASE_DIR / ".certs"
MAX_UPLOAD_BYTES = 50 * 1024 * 1024  # 50 MB

MIME_TO_EXT = {
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp",
    "image/heic": ".heic",
    "image/heif": ".heif",
}

print_lock = threading.Lock()


def detect_lan_ip() -> str:
    """Detect the primary LAN IPv4 address."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def ensure_self_signed_cert(host_ip: str) -> tuple[Path, Path]:
    """Generate (or reuse) a self-signed TLS certificate valid for host_ip."""
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    cert_path = CERT_DIR / "cert.pem"
    key_path = CERT_DIR / "key.pem"
    ip_marker = CERT_DIR / "host_ip.txt"

    if (
        cert_path.exists()
        and key_path.exists()
        and ip_marker.exists()
        and ip_marker.read_text(encoding="utf-8").strip() == host_ip
    ):
        return cert_path, key_path

    if not shutil.which("openssl"):
        sys.exit("Error: 'openssl' is required for HTTPS mode (or run with --http).")

    san = f"IP:{host_ip},DNS:localhost,IP:127.0.0.1"
    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
        "-days",
        "365",
        "-subj",
        f"/CN={host_ip}",
        "-addext",
        f"subjectAltName={san}",
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        sys.exit(f"Error generating TLS certificate:\n{result.stderr}")

    os.chmod(key_path, 0o600)
    ip_marker.write_text(host_ip, encoding="utf-8")
    return cert_path, key_path


def print_qr_code(url: str) -> None:
    """Render QR code in the terminal using qrencode if available."""
    if shutil.which("qrencode"):
        result = subprocess.run(
            ["qrencode", "-t", "ANSIUTF8", "-m", "2", url],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            print(result.stdout, end="")
            return
    print("(qrencode が見つかりませんでした。下のURLをスマホで開いてください)")


def format_size(num_bytes: int) -> str:
    if num_bytes >= 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.2f} MB"
    if num_bytes >= 1024:
        return f"{num_bytes / 1024:.0f} KB"
    return f"{num_bytes} B"


def log_line(message: str) -> None:
    timestamp = datetime.datetime.now().strftime("%H:%M:%S")
    with print_lock:
        print(f"[{timestamp}] {message}", flush=True)


def unique_photo_path(save_dir: Path, ext: str) -> Path:
    now = datetime.datetime.now()
    stem = now.strftime("%Y%m%d_%H%M%S_") + f"{now.microsecond // 1000:03d}"
    candidate = save_dir / f"{stem}{ext}"
    counter = 1
    while candidate.exists():
        candidate = save_dir / f"{stem}_{counter}{ext}"
        counter += 1
    return candidate


class PhotoServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        save_dir: Path,
        token: str | None,
    ) -> None:
        super().__init__(server_address, PhotoRequestHandler)
        self.save_dir = save_dir
        self.token = token
        self.file_lock = threading.Lock()
        self.upload_count = 0
        self.sub_lock = threading.Lock()
        self.subscribers: set[queue.Queue[str | None]] = set()
        self.shutdown_event = threading.Event()

    def process_request_thread(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        request.settimeout(60)
        if isinstance(request, ssl.SSLSocket):
            try:
                request.do_handshake()
            except (ssl.SSLError, OSError):
                self.shutdown_request(request)
                return
        super().process_request_thread(request, client_address)

    def add_subscriber(self) -> tuple[queue.Queue[str | None], int]:
        q: queue.Queue[str | None] = queue.Queue()
        with self.sub_lock:
            self.subscribers.add(q)
            count = len(self.subscribers)
        return q, count

    def remove_subscriber(self, q: queue.Queue[str | None]) -> int:
        with self.sub_lock:
            self.subscribers.discard(q)
            return len(self.subscribers)

    def trigger_shutter(self) -> int:
        with self.sub_lock:
            targets = list(self.subscribers)
        for q in targets:
            q.put("shutter")
        return len(targets)

    def close_subscribers(self) -> None:
        self.shutdown_event.set()
        with self.sub_lock:
            targets = list(self.subscribers)
        for q in targets:
            q.put(None)


class PhotoRequestHandler(BaseHTTPRequestHandler):
    server: PhotoServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        # Suppress noisy per-request access logs; events and uploads are logged cleanly.
        return

    def _is_authorized(self, provided: str | None) -> bool:
        expected = self.server.token
        if not expected:
            return True
        if not provided:
            return False
        return hmac.compare_digest(provided, expected)

    def _send_json(self, status: HTTPStatus, payload: dict[str, object]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _handle_events(self, token: str | None) -> None:
        if not self._is_authorized(token):
            self.send_error(HTTPStatus.UNAUTHORIZED, "Invalid or missing token")
            return

        self.close_connection = True
        self.connection.settimeout(30)
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        q, count = self.server.add_subscriber()
        log_line(f"Connected ({count} device{'s' if count != 1 else ''})")
        try:
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()

            while not self.server.shutdown_event.is_set():
                try:
                    event = q.get(timeout=15)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    continue

                if event is None:
                    break
                self.wfile.write(f"event: {event}\ndata: 1\n\n".encode("utf-8"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
            pass
        finally:
            remaining = self.server.remove_subscriber(q)
            if not self.server.shutdown_event.is_set():
                log_line(f"Disconnected ({remaining} device{'s' if remaining != 1 else ''})")

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        token = query.get("t", [None])[0]

        if parsed.path == "/favicon.ico":
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        if parsed.path == "/events":
            self._handle_events(token)
            return

        if parsed.path != "/":
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        if not self._is_authorized(token):
            self.send_error(HTTPStatus.UNAUTHORIZED, "Invalid or missing token")
            return

        if not INDEX_HTML.exists():
            self.send_error(HTTPStatus.INTERNAL_SERVER_ERROR, "index.html not found")
            return

        content = INDEX_HTML.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(content)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        token = self.headers.get("X-Token") or query.get("t", [None])[0]

        if parsed.path == "/shutter":
            self.close_connection = True
            if not self._is_authorized(token):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"})
                return
            count = self.server.trigger_shutter()
            log_line(
                f"Remote shutter -> {count} device{'s' if count != 1 else ''}"
                if count > 0
                else "Remote shutter: 接続中のスマホがありません"
            )
            self._send_json(HTTPStatus.OK, {"ok": True, "triggered": count})
            return

        if parsed.path != "/upload":
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        if not self._is_authorized(token):
            self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "unauthorized"})
            return

        content_length_raw = self.headers.get("Content-Length")
        if not content_length_raw or not content_length_raw.isdigit():
            self._send_json(HTTPStatus.LENGTH_REQUIRED, {"ok": False, "error": "missing content-length"})
            return

        content_length = int(content_length_raw)
        if content_length <= 0 or content_length > MAX_UPLOAD_BYTES:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"ok": False, "error": "invalid size"})
            return

        content_type = (self.headers.get("Content-Type") or "image/jpeg").split(";")[0].strip().lower()
        ext = MIME_TO_EXT.get(content_type, ".jpg")

        # Stream request body to a temporary file in save_dir, then atomically rename.
        tmp_path: Path | None = None
        remaining = content_length
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=".upload_", suffix=".tmp", dir=self.server.save_dir)
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "wb") as f:
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        raise ConnectionResetError("Unexpected EOF while reading upload")
                    f.write(chunk)
                    remaining -= len(chunk)

            with self.server.file_lock:
                dest_path = unique_photo_path(self.server.save_dir, ext)
                os.replace(tmp_path, dest_path)
                tmp_path = None
                self.server.upload_count += 1
                count = self.server.upload_count

            log_line(f"#{count} Saved: {dest_path.name} ({format_size(content_length)})")

            self._send_json(
                HTTPStatus.OK,
                {"ok": True, "filename": dest_path.name, "size": content_length},
            )
        except Exception as exc:
            if tmp_path and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            with print_lock:
                print(f"[ERROR] Upload failed: {exc}", file=sys.stderr, flush=True)
            try:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": "save failed"})
            except OSError:
                pass


def keyboard_shutter_loop(server: PhotoServer, stop_event: threading.Event) -> None:
    """Trigger remote shutter when Space or Enter is pressed in an interactive terminal."""
    if not sys.stdin.isatty():
        return
    try:
        import termios
        import tty
    except ImportError:
        return

    fd = sys.stdin.fileno()
    old_settings = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        while not stop_event.is_set():
            rlist, _, _ = select.select([fd], [], [], 0.1)
            if not rlist:
                continue
            ch = os.read(fd, 1)
            if not ch:
                break
            if ch in (b" ", b"\r", b"\n"):
                count = server.trigger_shutter()
                if count > 0:
                    log_line(f"Remote shutter -> {count} device{'s' if count != 1 else ''}")
                else:
                    log_line("Remote shutter: 接続中のスマホがありません")
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="スマホから写真をバックグラウンド受信するサーバー")
    parser.add_argument("-o", "--dir", default="photos", help="保存先ディレクトリ (デフォルト: ./photos)")
    parser.add_argument("-p", "--port", type=int, default=8443, help="待ち受けポート (デフォルト: 8443)")
    parser.add_argument("--host", default=None, help="QRコードに埋め込むPCのIPアドレス (省略時は自動検出)")
    parser.add_argument("--http", action="store_true", help="HTTPSを使わずHTTPで起動する")
    parser.add_argument("--no-token", action="store_true", help="URLトークン認証を無効にする")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    save_dir = Path(args.dir).expanduser().resolve()
    save_dir.mkdir(parents=True, exist_ok=True)

    host_ip = args.host or detect_lan_ip()
    token = None if args.no_token else secrets.token_urlsafe(8)
    scheme = "http" if args.http else "https"
    url = f"{scheme}://{host_ip}:{args.port}/"
    if token:
        url += f"?t={token}"

    httpd = PhotoServer(("0.0.0.0", args.port), save_dir=save_dir, token=token)

    if not args.http:
        cert_path, key_path = ensure_self_signed_cert(host_ip)
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        httpd.socket = ssl_ctx.wrap_socket(
            httpd.socket,
            server_side=True,
            do_handshake_on_connect=False,
        )

    print()
    print_qr_code(url)
    print(f"URL     : {url}")
    print(f"Save to : {save_dir}")
    if not args.http:
        print("Note    : 初回接続時に自己署名証明書の警告が出ます。「詳細」→「続行」で進んでください。")
    print("Remote  : Space / Enter でリモートシャッター (Ctrl+C で終了)\n", flush=True)

    stop_kb = threading.Event()
    kb_thread = threading.Thread(target=keyboard_shutter_loop, args=(httpd, stop_kb), daemon=True)
    kb_thread.start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n終了します。")
    finally:
        stop_kb.set()
        kb_thread.join(timeout=1.0)
        httpd.close_subscribers()
        httpd.server_close()


if __name__ == "__main__":
    main()
