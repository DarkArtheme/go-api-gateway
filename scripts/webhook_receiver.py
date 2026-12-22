#!/usr/bin/env python3
"""Приёмник webhook для стенда: проверяет подпись и печатает уведомления, по одному на строку.

Запуск: WEBHOOK_SECRET=... webhook_receiver.py --bind 127.0.0.1 --port 9000
"""

import argparse
import datetime as dt
import hashlib
import hmac
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 1 << 20


def valid_signature(secret, body, header):
    expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), (header or "").encode())


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if not 0 < length <= MAX_BODY:
            self.send_error(413)
            return
        body = self.rfile.read(length)
        if not valid_signature(self.server.secret, body, self.headers.get("X-Signature-256")):
            self.send_error(401)
            return
        received = dt.datetime.now(dt.timezone.utc).isoformat()
        print(json.dumps({"delivered": received, "incident": json.loads(body)}, ensure_ascii=False), flush=True)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


def main():
    parser = argparse.ArgumentParser(description="Приёмник webhook с проверкой подписи")
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9000)
    args = parser.parse_args()
    secret = os.environ.get("WEBHOOK_SECRET", "")
    if not secret:
        sys.exit("WEBHOOK_SECRET не задан")
    server = ThreadingHTTPServer((args.bind, args.port), Handler)
    server.secret = secret.encode()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
