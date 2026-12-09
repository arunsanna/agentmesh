#!/usr/bin/env python3
"""Simple test backend for ModSecurity evaluation"""

from http.server import HTTPServer, BaseHTTPRequestHandler
import json

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        # Healthcheck endpoint
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        response = {'status': 'ok'}
        self.wfile.write(json.dumps(response).encode())

    def do_POST(self):
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length)

        # Always return success - we only care about ModSecurity blocking
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()

        response = {'status': 'received', 'message': 'Test endpoint'}
        self.wfile.write(json.dumps(response).encode())

    def log_message(self, format, *args):
        pass  # Suppress logging

if __name__ == '__main__':
    server = HTTPServer(('0.0.0.0', 8000), Handler)
    print('Test backend listening on :8000', flush=True)
    server.serve_forever()
