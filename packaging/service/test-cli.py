#!/usr/bin/env python3
"""Exercise only the installed CLI's HTTP helper with synthetic credentials.

Run as root on Linux: python3 packaging/service/test-cli.py
The observer drops to an unrelated UID and reads only the known curl child.
No installed service, production configuration or external server is used.
"""

import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest


class PrivateOperatorHeader(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sys.platform != 'linux' or os.geteuid() != 0:
            raise RuntimeError('This integration test requires Linux root to drop the observer UID.')
        source = Path(__file__).resolve().parents[2] / 'packaging/service/garrett-service'
        lines = source.read_text().splitlines()
        cls.functions = '\n'.join(
            next(line for line in lines if line.startswith(name + '() { '))
            for name in ('setting', 'api')
        )

    def request(self, api_path, token):
        with tempfile.TemporaryDirectory(prefix='sentinel-cli-test-') as folder:
            root = Path(folder)
            root.chmod(0o700)
            subprocess.run([
                '/usr/bin/openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt',
                'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1', '-subj',
                '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost',
                '-keyout', str(root / 'tls.key'), '-out', str(root / 'tls.crt'),
            ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            arrived = threading.Event()
            authenticated = []

            class Handler(http.server.BaseHTTPRequestHandler):
                def log_message(self, *_args):
                    pass

                def do_GET(self):
                    valid = self.headers.get('Authorization') == 'Bearer ' + token and self.path == api_path
                    authenticated.append(valid)
                    arrived.set()
                    # Keep our known curl child alive while the unrelated UID observes it.
                    time.sleep(1)
                    self.send_response(200 if valid else 401)
                    self.end_headers()
                    self.wfile.write(b'{"ok":true}')

            server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(root / 'tls.crt', root / 'tls.key')
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            conf = root / 'service.conf'
            conf.write_text('PORT=' + str(server.server_port) + '\nADMIN_TOKEN=' + token + '\n')
            conf.chmod(0o600)

            def observer():
                os.setgroups([])
                os.setgid(65534)
                os.setuid(65534)

            denied = subprocess.run([
                sys.executable, '-c',
                'import pathlib,sys\ntry: pathlib.Path(sys.argv[1]).read_bytes(); print("readable")'
                '\nexcept PermissionError: print("denied")', str(conf),
            ], preexec_fn=observer, capture_output=True, text=True, check=True)
            self.assertEqual(denied.stdout.strip(), 'denied')
            env = dict(os.environ, ETC=str(root), PATH='/usr/bin:/bin')
            client = subprocess.Popen([
                '/bin/sh', '-c', self.functions + '\napi "$1"', 'synthetic-api', api_path,
            ], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                self.assertTrue(arrived.wait(5), 'Synthetic HTTPS request did not arrive')
                children = Path('/proc/' + str(client.pid) + '/task/' + str(client.pid) + '/children').read_text().split()
                curl_pid = None
                for pid in children:
                    try:
                        if Path('/proc/' + pid + '/comm').read_text().strip() == 'curl':
                            curl_pid = pid
                            break
                    except FileNotFoundError:
                        pass
                self.assertIsNotNone(curl_pid, 'The expected synthetic curl child must exist')
                observed = subprocess.run([
                    sys.executable, '-c',
                    'import pathlib,sys;sys.stdout.buffer.write(pathlib.Path("/proc/"+sys.argv[1]+"/cmdline").read_bytes())',
                    curl_pid,
                ], preexec_fn=observer, capture_output=True, check=True).stdout
                # Do not put the token or captured arguments in assertion output.
                self.assertFalse(token.encode() in observed, 'Operator credential appeared in curl arguments')
                stdout, _stderr = client.communicate(timeout=8)
                self.assertEqual(client.returncode, 0)
                self.assertEqual(authenticated, [True])
                self.assertEqual(json.loads(stdout), {'ok': True})
            finally:
                if client.poll() is None:
                    client.kill()
                client.communicate()
                server.shutdown()
                server.server_close()
                thread.join()

    def test_devices_header_is_private_and_authenticated(self):
        self.request('/v1/devices', 'synthetic-only-' + 'a' * 48)

    def test_cases_query_and_literal_header_symbols(self):
        self.request('/v1/cases?state=open', 'synthetic-only-%s+"quoted"/value=1')


if __name__ == '__main__':
    unittest.main(verbosity=2)
