"""A stand-in for api.github.com, so ghgate can be tried with no account: one
repository, an ETag, rate-limit headers, and a line on stderr for every call
that reaches it."""

import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BODY = b'{"full_name": "octo/demo"}'
ETAG = '"v1"'
remaining = 5000


class GitHub(BaseHTTPRequestHandler):
    def do_GET(self):
        global remaining
        time.sleep(1)  # long enough for reads sent together to overlap
        unchanged = self.headers.get("If-None-Match") == ETAG
        if not unchanged:
            remaining -= 1  # GitHub does not count a 304
        print(f"upstream: GET {self.path} -> {304 if unchanged else 200}", file=sys.stderr, flush=True)
        self.send_response(304 if unchanged else 200)
        self.send_header("ETag", ETAG)
        self.send_header("X-RateLimit-Resource", "core")
        self.send_header("X-RateLimit-Limit", "5000")
        self.send_header("X-RateLimit-Remaining", str(remaining))
        self.send_header("X-RateLimit-Reset", str(int(time.time()) + 3600))
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "0" if unchanged else str(len(BODY)))
        self.end_headers()
        if not unchanged:
            self.wfile.write(BODY)

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), GitHub).serve_forever()
