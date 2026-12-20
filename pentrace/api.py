"""Local API for the PENTRACE Burp extension.

Listens on 127.0.0.1 only. Every request needs `Authorization: Bearer <token>` (the token lives
in <home>/api.token) and a Host header naming this listener, which stops web pages from
reaching it through DNS rebinding. Posted issues go through the same path as
`pentrace import burp`: copied, hashed, scope-filtered, de-duplicated and audited.
"""

import hmac
import json
import os
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, cast

from pentrace.config import Settings
from pentrace.core import assessments as svc
from pentrace.core import intel
from pentrace.db import make_session_factory, utcnow

DEFAULT_PORT = 8799
MAX_BODY = 10 * 1024 * 1024
ISSUES = "/api/v1/burp/issues"
HEALTH = "/api/v1/health"


def token(settings: Settings, rotate: bool = False) -> str:
    path = settings.home / "api.token"
    if rotate or not path.is_file():
        path.write_text(secrets.token_urlsafe(32), encoding="utf-8")
        os.chmod(path, 0o600)  # readable by the owner only
    return path.read_text(encoding="utf-8").strip()


def make_server(settings: Settings, port: int = DEFAULT_PORT) -> ThreadingHTTPServer:
    expected = f"Bearer {token(settings)}".encode()
    Session_ = make_session_factory(settings.db_path)
    lock = threading.Lock()  # ponytail: one import at a time; Burp posts are small and rare

    class Handler(BaseHTTPRequestHandler):
        server_version = "PENTRACE"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass  # requests are audited instead

        def _reply(self, code: int, data: dict[str, Any]) -> None:
            body = json.dumps(data).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _allowed(self) -> bool:
            port = cast(ThreadingHTTPServer, self.server).server_port
            if self.headers.get("Host", "") not in (f"127.0.0.1:{port}", f"localhost:{port}"):
                self._reply(403, {"error": "unexpected Host header"})
                return False
            auth = self.headers.get("Authorization", "").encode()
            if not hmac.compare_digest(auth, expected):
                with Session_() as s:
                    svc.audit(s, "api.denied", target=self.path, decision="bad token")
                    s.commit()
                self._reply(401, {"error": "missing or wrong API token"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            if not self._allowed():
                return
            if self.path != HEALTH:
                self._reply(404, {"error": "not found"})
                return
            with Session_() as s:
                a = svc.get_active(s, settings)
                self._reply(200, {"ok": True, "assessment": a.code if a else None})

        def do_POST(self) -> None:  # noqa: N802
            if not self._allowed():
                return
            if self.path != ISSUES:
                self._reply(404, {"error": "not found"})
                return
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                self._reply(415, {"error": "send application/json"})
                return
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self._reply(411, {"error": "Content-Length required"})
                return
            if not 0 < length <= MAX_BODY:
                self._reply(413, {"error": f"body must be 1 byte to {MAX_BODY} bytes"})
                return
            incoming = settings.home / "incoming"
            incoming.mkdir(exist_ok=True)
            stamp = utcnow().strftime("%Y%m%d-%H%M%S-%f")
            tmp = incoming / f"burp-extension-{stamp}.json"
            tmp.write_bytes(self.rfile.read(length))
            try:
                with lock, Session_() as s:
                    job, r = intel.import_file(s, settings, "burp", tmp)
                    self._reply(
                        200,
                        {
                            "job": job.code,
                            "new": r.new_findings,
                            "seen_again": r.seen_again,
                            "out_of_scope": r.out_of_scope,
                        },
                    )
            except intel.StartError as e:
                self._reply(409, {"error": str(e)})
            finally:
                tmp.unlink(missing_ok=True)  # the job folder keeps the hashed copy

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)
