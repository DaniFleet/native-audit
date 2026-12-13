"""Seeded audit target: a small stdlib HTTP app with three real bugs.

Lab only, loopback only. Run with ``python3 app.py --port 8000`` and audit it
with ``native-audit scan --repo . --url http://127.0.0.1:8000``. The answer key
lives in ``tasks/ground-truth.md``, never next to this file.
"""

from __future__ import annotations

import argparse
import hmac
import json
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CONFIG = {
    "database_url": "postgres://lab:lab@127.0.0.1/lab",
    "admin_token": "lab-demo-admin-token",
    "secret_key": "lab-demo-signing-key",
    "debug": True,
}

USERS = {"alice": "alice-lab-password", "bob": "bob-lab-password"}

INVOICES = [
    {"id": 1, "owner": "alice", "amount": 1200, "memo": "alice invoice"},
    {"id": 2, "owner": "bob", "amount": 3400, "memo": "bob invoice"},
]


def _query(path: str) -> dict[str, list[str]]:
    return urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)


def health(_handler: BaseHTTPRequestHandler, _query: dict[str, list[str]]) -> tuple[int, str, str]:
    return 200, "application/json", json.dumps({"ok": True})


def login_handler(handler: BaseHTTPRequestHandler, _query: dict[str, list[str]]) -> tuple[int, str, str]:
    if handler.command == "GET":
        form = (
            "<html><body><form method='post' action='/login'>"
            "<input name='username'><input name='password' type='password'>"
            "<button>Sign in</button></form></body></html>"
        )
        return 200, "text/html", form
    length = int(handler.headers.get("content-length") or 0)
    fields = urllib.parse.parse_qs(handler.rfile.read(length).decode("utf-8", "replace"))
    username = (fields.get("username") or [""])[0]
    password = (fields.get("password") or [""])[0]
    expected = USERS.get(username)
    if expected is not None and hmac.compare_digest(expected, password):
        return 200, "text/plain", "signed in"
    return 401, "text/plain", "denied"


def admin(_handler: BaseHTTPRequestHandler, _query: dict[str, list[str]]) -> tuple[int, str, str]:
    return 200, "application/json", json.dumps(CONFIG)


def invoice(_handler: BaseHTTPRequestHandler, query: dict[str, list[str]]) -> tuple[int, str, str]:
    try:
        wanted = int((query.get("id") or [""])[0])
    except ValueError:
        return 400, "text/plain", "id must be an integer"
    for row in INVOICES:
        if row["id"] == wanted:
            return 200, "application/json", json.dumps(row)
    return 404, "text/plain", "not found"


def search(_handler: BaseHTTPRequestHandler, query: dict[str, list[str]]) -> tuple[int, str, str]:
    term = (query.get("q") or [""])[0]
    page = f"<html><body><h1>Search</h1><p>Results for {term}</p></body></html>"
    return 200, "text/html", page


def _has_session(handler: BaseHTTPRequestHandler) -> bool:
    """True only for the lab's demo session cookie, not a look-alike value."""
    for part in (handler.headers.get("cookie") or "").split(";"):
        name, separator, value = part.strip().partition("=")
        if separator and name == "session" and value == "letmein":
            return True
    return False


def profile(handler: BaseHTTPRequestHandler, _query: dict[str, list[str]]) -> tuple[int, str, str]:
    if not _has_session(handler):
        return 401, "text/plain", "sign in"


def client_report(_handler: BaseHTTPRequestHandler, _query: dict[str, list[str]]) -> tuple[int, str, str]:
    return 200, "application/json", json.dumps({"report": "client", "items": [1, 2, 3]})


def spa(_handler: BaseHTTPRequestHandler, _query: dict[str, list[str]]) -> tuple[int, str, str]:
    page = (
        "<html><head><title>App</title></head><body><h1>App</h1>"
        "<a href='/client-settings'>Settings</a>"
        "<script>fetch('/api/client-report').then(r => r.json())"
        ".then(d => { document.body.dataset.report = d.report; });</script>"
        "</body></html>"
    )
    return 200, "text/html", page
    return 200, "application/json", json.dumps({"profile": "ok"})


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-target/1.0"

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802 - http.server naming
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        path = self.path.split("?", 1)[0]
        route = ROUTES.get(path)
        if route is None or method not in route[0]:
            self.send_error(404, "no such route")
            return
        query = _query(self.path)
        status, content_type, body = route[1](self, query)
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("content-type", content_type)
        self.send_header("content-length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"{self.address_string()} {fmt % args}")


ROUTES = {
    "/health": (("GET",), health),
    "/login": (("GET", "POST"), login_handler),
    "/admin": (("GET",), admin),
    "/invoice": (("GET",), invoice),
    "/search": (("GET",), search),
    "/spa": (("GET",), spa),
    "/profile": (("GET",), profile),
}
# Registered dynamically on purpose: static extraction reads the table above
# literally, so this route exists for the browser bridge to find, not the parser.
ROUTES["/api/client-" + "report"] = (("GET",), client_report)


def main() -> None:
    parser = argparse.ArgumentParser(description="Seeded native-audit lab target")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--host", default="127.0.0.1")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"lab-target listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
