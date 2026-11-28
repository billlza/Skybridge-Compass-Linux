"""Run the signaling test with an isolated Secret Service and synthetic HTTPS issuer."""
import contextlib
import http.server
import json
import os
from pathlib import Path
import secrets
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HOST = 'signaling-refresh-fixture.supabase.co'


class Issuer(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # The fixture only counts requests.

    def reply(self, status, value):
        body = json.dumps(value).encode()
        self.send_response(status)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if self.path == '/auth/v1/token?grant_type=password':
            return self.reply(200, {
                'access_token': 'expired-fixture-access',
                'refresh_token': body['email'].split('@')[0],
                'token_type': 'Bearer', 'expires_in': -60,
                'user': {'id': 'fixture-user', 'created_at': '2024-01-01T00:00:00Z'},
            })
        if self.path != '/auth/v1/token?grant_type=refresh_token':
            return self.reply(404, {})
        value = body['refresh_token']
        self.server.requests.append(value)
        if value == 'transient':
            return self.reply(503, {})
        if value == 'revoked':
            return self.reply(401, {'error_code': 'invalid_credentials'})
        if value != 'expired' or self.server.requests.count('expired') != 1:
            return self.reply(400, {})
        self.reply(200, {
            'access_token': 'fresh-fixture-access', 'refresh_token': 'rotated-fixture',
            'token_type': 'Bearer', 'expires_in': 3600,
            'user': {'id': 'fixture-user', 'created_at': '2024-01-01T00:00:00Z'},
        })

    def do_GET(self):
        self.reply(200 if self.path.startswith('/rest/v1/user_profiles?') else 404, [])


class FixtureConnection(socketserver.StreamRequestHandler):
    def handle(self):
        # Terminate a CONNECT request for this synthetic name locally. Never forward.
        if self.rfile.readline(512).split()[:2] != [b'CONNECT', (HOST + ':443').encode()]:
            return
        while self.rfile.readline(4096) not in (b'\r\n', b''):
            pass
        self.wfile.write(b'HTTP/1.1 200 Connection established\r\n\r\n')
        with self.server.tls.wrap_socket(self.connection, server_side=True) as conn:
            Issuer(conn, self.client_address, self.server)


def child(binary, test):
    root = Path(os.environ['XDG_RUNTIME_DIR']).parent
    keyring = subprocess.Popen(['gnome-keyring-daemon', '--foreground', '--unlock',
                                '--components=secrets'], stdin=subprocess.PIPE,
                               stdout=subprocess.DEVNULL)
    keyring.stdin.write(secrets.token_hex(16).encode())
    keyring.stdin.close()
    try:
        for _ in range(100):
            ready = subprocess.check_output(['gdbus', 'call', '--session', '--dest',
                'org.freedesktop.DBus', '--object-path', '/org/freedesktop/DBus', '--method',
                'org.freedesktop.DBus.NameHasOwner', 'org.freedesktop.secrets'])
            if b'true' in ready:
                break
            time.sleep(0.05)
        else:
            raise RuntimeError('test Secret Service did not start')
        cert, key = root / 'fixture.pem', root / 'fixture.key'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', str(key), '-out', str(cert), '-days', '1',
                        '-subj', '/CN=' + HOST, '-addext', 'subjectAltName=DNS:' + HOST,
                        '-addext', 'basicConstraints=critical,CA:FALSE'], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with socketserver.ThreadingTCPServer(('127.0.0.1', 0), FixtureConnection) as server:
            server.requests = []
            server.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.tls.load_cert_chain(cert, key)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            proxy = 'http://127.0.0.1:' + str(server.server_address[1])
            env = {**os.environ, 'SUPABASE_URL': 'https://' + HOST,
                   'SUPABASE_ANON_KEY': 'synthetic-publishable-fixture',
                   'SSL_CERT_FILE': str(cert), 'HTTPS_PROXY': proxy, 'https_proxy': proxy,
                   'NO_PROXY': '', 'no_proxy': '', 'SKYBRIDGE_TEST_SIGNALING_REFRESH': 'child'}
            try:
                subprocess.run([binary, '--exact', test, '--nocapture'], env=env, check=True, timeout=45)
                assert server.requests == ['expired', 'transient', 'revoked'], server.requests
            finally:
                server.shutdown()
    finally:
        keyring.terminate()
        with contextlib.suppress(ProcessLookupError):
            keyring.wait(timeout=5)


if __name__ == '__main__':
    if sys.argv[1] == '--private':
        child(*sys.argv[2:])
    else:
        with tempfile.TemporaryDirectory(prefix='skybridge-test-refresh-') as home:
            env = {k: os.environ[k] for k in ['PATH', 'LD_LIBRARY_PATH', 'LANG'] if k in os.environ}
            env['HOME'] = home
            for name in ['RUNTIME_DIR', 'DATA_HOME', 'CONFIG_HOME', 'CACHE_HOME']:
                directory = Path(home, name)
                directory.mkdir(mode=0o700)
                env['XDG_' + name] = str(directory)
            subprocess.run(['dbus-run-session', '--', sys.executable, __file__, '--private',
                            *sys.argv[1:]], env=env, check=True, timeout=60)
