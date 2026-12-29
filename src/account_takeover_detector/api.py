"""HTTP JSON API (stdlib http.server).

GET /health /metrics /assessments /accounts/{id}/profile
POST /assess /assess/batch /confirm-mfa /accounts/{id}/revoke-device
     /accounts/{id}/trust-network /blocklist /blocklist/remove /seed /evaluate
"""
from __future__ import annotations
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse
from .errors import AppError, NotFoundError, ValidationError
from .service import TakeoverService

def _page(query):
    try:
        return {"limit": int(query.get("limit", ["50"])[0]),
                "offset": int(query.get("offset", ["0"])[0])}
    except ValueError as exc:
        raise ValidationError("limit/offset must be integers") from exc

def make_handler(service: TakeoverService):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *args):
            pass
        def _send(self, status, payload):
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def _body(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > 1048576:
                raise ValidationError("request body too large")
            raw = self.rfile.read(length) if length else b"{}"
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValidationError("body must be JSON") from exc
            if not isinstance(data, dict):
                raise ValidationError("body must be a JSON object")
            return data
        def _route(self, method):
            parsed = urlparse(self.path)
            parts = [unquote(p) for p in parsed.path.split("/") if p]
            query = parse_qs(parsed.query)
            try:
                if method == "GET" and parts == ["health"]:
                    self._send(200, service.health())
                elif method == "GET" and parts == ["metrics"]:
                    self._send(200, service.metrics_snapshot())
                elif method == "GET" and parts == ["assessments"]:
                    self._send(200, service.list_assessments(
                        account_id=query.get("account_id", [None])[0],
                        decision=query.get("decision", [None])[0], **_page(query)))
                elif method == "GET" and len(parts) == 3 and parts[0] == "accounts" \
                        and parts[2] == "profile":
                    self._send(200, service.profile(parts[1]))
                elif method == "POST" and parts == ["assess"]:
                    self._send(200, service.assess(self._body()))
                elif method == "POST" and parts == ["assess", "batch"]:
                    self._send(200, service.assess_batch(self._body().get("events", [])))
                elif method == "POST" and parts == ["confirm-mfa"]:
                    self._send(200, service.confirm_mfa(self._body()))
                elif method == "POST" and len(parts) == 3 and parts[0] == "accounts" \
                        and parts[2] == "revoke-device":
                    d = self._body()
                    self._send(200, service.revoke_device(parts[1], str(d.get("device_id", ""))))
                elif method == "POST" and len(parts) == 3 and parts[0] == "accounts" \
                        and parts[2] == "trust-network":
                    d = self._body()
                    self._send(200, service.trust_network(parts[1], str(d.get("network_id", ""))))
                elif method == "POST" and parts == ["blocklist"]:
                    d = self._body()
                    self._send(201, service.block_ip(str(d.get("ip", "")), str(d.get("reason", ""))))
                elif method == "POST" and parts == ["blocklist", "remove"]:
                    d = self._body()
                    self._send(200, service.unblock_ip(str(d.get("ip", ""))))
                elif method == "POST" and parts == ["seed"]:
                    self._body(); self._send(201, service.seed())
                elif method == "POST" and parts == ["evaluate"]:
                    self._body(); self._send(200, service.evaluate_synthetic())
                else:
                    raise NotFoundError(f"no route {method} {parsed.path}")
            except AppError as exc:
                self._send(exc.status, {"error": exc.code, "detail": str(exc)})
            except (ValueError, TypeError) as exc:
                self._send(400, {"error": "validation_error", "detail": str(exc)})
            except Exception as exc:
                self._send(500, {"error": "internal_error", "detail": str(exc)})
        def do_GET(self):
            self._route("GET")
        def do_POST(self):
            self._route("POST")
    return Handler

def create_server(service, host, port):
    return ThreadingHTTPServer((host, port), make_handler(service))

def serve_api(service, host, port):
    server = create_server(service, host, port)
    print(f"HTTP API on http://{host}:{port} (GET /health /assessments)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
