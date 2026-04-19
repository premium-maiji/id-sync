#!/usr/bin/env python3

from __future__ import annotations

import argparse
import atexit
import json
import re
import signal
import sqlite3
import subprocess
import threading
import time
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterable
from urllib.parse import parse_qs, urlparse


ROOT = Path(__file__).resolve().parent
TEMPLATE = ROOT / "index.html"
DEFAULT_DB_PATH = ROOT / "idsync.db"
TCP_EVENT_WINDOW_SECONDS = 15
DATA_WINDOW_SECONDS = 3600
RETENTION_SECONDS = 12 * 3600

TCPDUMP_PATTERN = re.compile(
    r"(?P<src_ip>\d+\.\d+\.\d+\.\d+)\.\d+\s*>\s*"
    r"(?P<dst_ip>\d+\.\d+\.\d+\.\d+)\.(?P<dst_port>\d+):.*TS val (?P<ts>\d+)"
)


def ensure_schema(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS tcp_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                tcptime INTEGER NOT NULL,
                captured_at REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_tcp_events_lookup
            ON tcp_events (client_ip, port, captured_at DESC);

            CREATE TABLE IF NOT EXISTS data_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                client_ip TEXT NOT NULL,
                port INTEGER NOT NULL,
                tcptime INTEGER NOT NULL,
                captured_at REAL NOT NULL,
                payload TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                created_at REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_data_records_lookup
            ON data_records (created_at DESC, tcptime);
            """
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Local runtime for the legacy pokon.xyz ID Sync demo using tcpdump."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host")
    parser.add_argument("--port", type=int, default=20000, help="Bind port")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="SQLite database path")
    parser.add_argument(
        "--capture-interface",
        default="en0,lo0",
        help="Comma-separated network interfaces used by tcpdump",
    )
    parser.add_argument(
        "--capture-port-range",
        default="10000-29999",
        help="Port range probed by the frontend",
    )
    return parser


def parse_capture_interfaces(raw_interfaces: str) -> list[str]:
    interfaces: list[str] = []
    for item in raw_interfaces.split(","):
        interface = item.strip()
        if interface and interface not in interfaces:
            interfaces.append(interface)
    return interfaces


@dataclass(frozen=True)
class TcpEvent:
    client_ip: str
    port: int
    tcptime: int
    captured_at: float


class CaptureStore:
    def __init__(self, db_path: Path):
        self.db_path = db_path

    def open(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def insert_tcp_event(self, event: TcpEvent) -> None:
        with self.open() as conn:
            conn.execute(
                """
                INSERT INTO tcp_events (client_ip, port, tcptime, captured_at)
                VALUES (?, ?, ?, ?)
                """,
                (event.client_ip, event.port, event.tcptime, event.captured_at),
            )
            conn.execute(
                "DELETE FROM tcp_events WHERE captured_at < ?",
                (time.time() - TCP_EVENT_WINDOW_SECONDS * 8,),
            )
            conn.commit()

    def wait_for_event(self, client_ip: str, port: int, timeout: float = 3.0) -> sqlite3.Row | None:
        deadline = time.time() + timeout
        while time.time() <= deadline:
            with self.open() as conn:
                row = conn.execute(
                    """
                    SELECT *
                    FROM tcp_events
                    WHERE client_ip = ?
                      AND port = ?
                      AND captured_at >= ?
                    ORDER BY captured_at DESC
                    LIMIT 1
                    """,
                    (client_ip, port, time.time() - TCP_EVENT_WINDOW_SECONDS),
                ).fetchone()
            if row is not None:
                return row
            time.sleep(0.05)
        return None

    def save_record(self, event: sqlite3.Row, payload: str, user_agent: str) -> None:
        now = time.time()
        with self.open() as conn:
            conn.execute(
                """
                INSERT INTO data_records (
                    client_ip, port, tcptime, captured_at, payload, user_agent, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event["client_ip"],
                    event["port"],
                    event["tcptime"],
                    event["captured_at"],
                    payload,
                    user_agent,
                    now,
                ),
            )
            conn.execute(
                "DELETE FROM data_records WHERE created_at < ?",
                (now - RETENTION_SECONDS,),
            )
            conn.commit()

    def find_matching_record(self, event: sqlite3.Row, user_agent: str) -> sqlite3.Row | None:
        scale = 100 if "Android" in user_agent else 1000
        cutoff = time.time() - DATA_WINDOW_SECONDS

        with self.open() as conn:
            rows = conn.execute(
                """
                SELECT *
                FROM data_records
                WHERE created_at >= ?
                ORDER BY captured_at DESC
                """,
                (cutoff,),
            ).fetchall()

        matches: list[tuple[float, float, sqlite3.Row]] = []
        for row in rows:
            udiff = scale * (event["captured_at"] - row["captured_at"])
            if udiff < 0:
                continue
            tdiff = event["tcptime"] - row["tcptime"]
            diff = abs(udiff - tdiff)
            if diff <= udiff * 0.5:
                matches.append((row["captured_at"], diff, row))

        if not matches:
            return None

        matches.sort(key=lambda item: item[0], reverse=True)
        return matches[0][2]

    def recent_events(self, limit: int = 5) -> Iterable[sqlite3.Row]:
        with self.open() as conn:
            return conn.execute(
                """
                SELECT id, client_ip, port, tcptime, captured_at
                FROM tcp_events
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()


class TcpdumpCapture:
    def __init__(self, store: CaptureStore, interfaces: list[str], port_range: str, server_port: int):
        self.store = store
        self.interfaces = interfaces
        self.port_range = port_range
        self.server_port = server_port
        self.processes: dict[str, subprocess.Popen[str]] = {}
        self.reader_threads: list[threading.Thread] = []
        self._stop_event = threading.Event()

    def start(self) -> None:
        capture_filter = (
            "("
            f"tcp and dst portrange {self.port_range}"
            f" or tcp and dst port {self.server_port}"
            ") and tcp[tcpflags] & tcp-syn != 0"
        )
        try:
            for interface in self.interfaces:
                cmd = [
                    "sudo",
                    "-n",
                    "tcpdump",
                    "-i",
                    interface,
                    "-nn",
                    "-tt",
                    "-l",
                    "-vvv",
                    capture_filter,
                ]
                process = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                )
                self.processes[interface] = process
                reader_thread = threading.Thread(
                    target=self._read_output,
                    args=(interface, process),
                    daemon=True,
                )
                self.reader_threads.append(reader_thread)
                reader_thread.start()

            deadline = time.time() + 2.0
            while time.time() <= deadline:
                dead_interfaces = [
                    interface
                    for interface, process in self.processes.items()
                    if process.poll() is not None
                ]
                if dead_interfaces:
                    raise RuntimeError(
                        "tcpdump exited immediately on "
                        + ", ".join(dead_interfaces)
                        + ". sudo/tcpdump permissions are required."
                    )
                time.sleep(0.05)
        except Exception:
            self.stop()
            raise

    def stop(self) -> None:
        self._stop_event.set()
        for process in self.processes.values():
            if process.poll() is None:
                process.terminate()
        for process in self.processes.values():
            if process.poll() is None:
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()
        self.processes = {}
        self.reader_threads = []

    def is_running(self) -> bool:
        return bool(self.processes) and all(process.poll() is None for process in self.processes.values())

    def interface_status(self) -> dict[str, bool]:
        return {
            interface: process.poll() is None
            for interface, process in self.processes.items()
        }

    def _read_output(self, interface: str, process: subprocess.Popen[str]) -> None:
        assert process.stdout is not None

        for raw_line in process.stdout:
            if self._stop_event.is_set():
                return
            line = raw_line.strip()
            if not line:
                continue
            match = TCPDUMP_PATTERN.search(line)
            if match is None:
                continue
            event = TcpEvent(
                client_ip=match.group("src_ip"),
                port=int(match.group("dst_port")),
                tcptime=int(match.group("ts")),
                captured_at=time.time(),
            )
            self.store.insert_tcp_event(event)


class LocalIdSyncHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LocalIdSync/2.0"

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        query = parse_qs(parsed.query, keep_blank_values=True)

        if path == "/":
            self.serve_file(TEMPLATE, "text/html; charset=utf-8")
            return

        if path == "/healthz":
            self.send_json(
                {
                    "ok": True,
                    "mode": "tcpdump",
                    "capture_running": self.server.capture.is_running(),
                    "capture_interfaces": self.server.capture.interfaces,
                    "capture_status": self.server.capture.interface_status(),
                }
            )
            return

        if path == "/set":
            self.handle_set(query)
            return

        if path == "/get":
            self.handle_get(query)
            return

        self.send_error(HTTPStatus.NOT_FOUND, "Not Found")

    def log_message(self, format: str, *args: object) -> None:
        return

    def parse_port(self, query: dict[str, list[str]]) -> int | None:
        raw_port = query.get("port", [""])[0]
        try:
            port = int(raw_port)
        except ValueError:
            return None
        if port < 1 or port > 65535:
            return None
        return port

    def wait_for_tcp_event(self, port: int, timeout: float = 3.0) -> sqlite3.Row | None:
        client_ip = self.client_address[0]
        return self.server.store.wait_for_event(client_ip, port, timeout=timeout)

    def wait_for_request_tcp_event(self) -> sqlite3.Row | None:
        return self.wait_for_tcp_event(self.server.server_address[1], timeout=1.0)

    def choose_event(self, probe_port: int) -> sqlite3.Row | None:
        request_event = self.wait_for_request_tcp_event()
        if request_event is not None:
            return request_event
        return self.wait_for_tcp_event(probe_port)

    def handle_set(self, query: dict[str, list[str]]) -> None:
        port = self.parse_port(query)
        payload = query.get("data", [""])[0]
        if port is None:
            self.send_json({"msg": "invalid port."}, status=HTTPStatus.BAD_REQUEST)
            return

        event = self.choose_event(port)
        if event is None:
            print(
                f"SET miss client={self.client_address[0]} port={port}: tcp timestamp not found",
                flush=True,
            )
            self.send_json(
                {"msg": "tcp timestamp not found. reload page and try again."},
                status=HTTPStatus.BAD_REQUEST,
            )
            return

        self.server.store.save_record(event, payload, self.headers.get("User-Agent", ""))
        print(
            f"SET ok client={event['client_ip']} port={event['port']} tcptime={event['tcptime']}",
            flush=True,
        )
        self.send_json({"msg": "data is set.", "mode": "tcptimestamp"})

    def handle_get(self, query: dict[str, list[str]]) -> None:
        port = self.parse_port(query)
        if port is None:
            self.send_text("", status=HTTPStatus.OK)
            return

        event = self.choose_event(port)
        if event is None:
            print(
                f"GET miss client={self.client_address[0]} port={port}: tcp timestamp not found",
                flush=True,
            )
            self.send_text("", status=HTTPStatus.OK)
            return

        record = self.server.store.find_matching_record(event, self.headers.get("User-Agent", ""))
        if record is None:
            print(
                f"GET no-match client={event['client_ip']} port={event['port']} tcptime={event['tcptime']}",
                flush=True,
            )
        else:
            print(
                f"GET ok client={event['client_ip']} port={event['port']} tcptime={event['tcptime']} matched_record={record['id']}",
                flush=True,
            )
        self.send_text("" if record is None else record["payload"], status=HTTPStatus.OK)

    def serve_file(self, path: Path, content_type: str) -> None:
        if not path.is_file():
            self.send_error(HTTPStatus.NOT_FOUND, "Not Found")
            return
        data = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, payload: dict[str, object], status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_text(self, payload: str, status: HTTPStatus = HTTPStatus.OK) -> None:
        body = payload.encode("utf-8")
        self.send_response(status)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class LocalIdSyncServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        store: CaptureStore,
        capture: TcpdumpCapture,
    ):
        self.store = store
        self.capture = capture
        super().__init__(server_address, handler_class)


def install_signal_handlers(capture: TcpdumpCapture) -> None:
    def handler(signum, frame) -> None:  # type: ignore[unused-argument]
        capture.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGINT, handler)
    signal.signal(signal.SIGTERM, handler)
    atexit.register(capture.stop)


def main() -> None:
    args = build_parser().parse_args()
    db_path = Path(args.db).resolve()
    ensure_schema(db_path)

    store = CaptureStore(db_path)
    capture_interfaces = parse_capture_interfaces(args.capture_interface)
    if not capture_interfaces:
        raise RuntimeError("at least one capture interface is required")

    capture = TcpdumpCapture(store, capture_interfaces, args.capture_port_range, args.port)
    capture.start()
    install_signal_handlers(capture)

    server = LocalIdSyncServer((args.host, args.port), LocalIdSyncHandler, store, capture)
    print(f"Serving local ID Sync on http://{args.host}:{args.port}")
    print(f"SQLite database: {db_path}")
    print(
        "Capture mode: tcpdump on "
        + ", ".join(capture_interfaces)
        + f" for {args.capture_port_range}"
    )
    try:
        server.serve_forever()
    finally:
        capture.stop()
        server.server_close()


if __name__ == "__main__":
    main()
