"""Local fault injection: forward untouched requests to the real local API."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading

import requests


@contextmanager
def intercept(suite, responder):
    """responder(request, index) returns (HTTP status, JSON/text) or None to forward.

    Requests include operation, variables and raw body (for multipart uploads).
    Captures stay in memory and never include authentication headers in reports.
    """
    calls, errors = [], []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_POST(self):
            raw = self.rfile.read(int(self.headers['Content-Length']))
            try:
                request = json.loads(raw)
            except (ValueError, UnicodeDecodeError):
                request = {'operationName': 'uploadSbom', 'raw': raw}
            calls.append(request)
            try:
                response = responder(request, len(calls))
                if response is None:
                    upstream = requests.post(suite.url, data=raw, headers={
                        'Authorization': 'Bearer ' + suite.secret,
                        'Content-Type': self.headers['Content-Type']}, timeout=30,
                        allow_redirects=False)
                    status, body = upstream.status_code, upstream.content
                else:
                    status, payload = response
                    body = (payload if isinstance(payload, str) else json.dumps(payload)).encode()
            except Exception as exc:
                errors.append(str(exc))
                status, body = 500, b'{"errors":[{"message":"Fixture handler failed"}]}'
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    previous = getattr(suite, 'case_kind', 'live')
    suite.case_kind = 'injected'
    try:
        # Responders script calls by number; the platform notices request would shift them.
        yield dict(suite.env, INTERLYNK_API_URL=f'http://127.0.0.1:{server.server_port}/graphql',
                   PYLYNK_NO_NOTICES='1'), calls
        if errors:
            raise AssertionError('Local fixture handler failed: ' + '; '.join(errors))
    finally:
        suite.case_kind = previous
        server.shutdown()
        server.server_close()
        thread.join()
