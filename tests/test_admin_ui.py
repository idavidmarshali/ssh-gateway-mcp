import http.client
import re
import secrets
import threading
import time
import unittest
from urllib.parse import urlencode

from admin_ui import AdminServer, Handler, LOGIN, SESSION, dashboard, password_hash


class AdminTest(unittest.TestCase):
    def setUp(self):
        self.now = int(time.time())
        self.state = {'revision': 1, 'locked': False, 'failures': 0, 'epoch': 1,
                      'sources': [], 'keys': [], 'targets': []}
        self.mutations = []
        test = self

        class TestHandler(Handler):
            def call(self, action, payload):
                if action == 'login':
                    if payload['correct']:
                        test.state['failures'] = 0
                    else:
                        test.state['failures'] += 1
                        if test.state['failures'] == 4:
                            test.state['locked'] = True
                            test.state['epoch'] += 1
                    return dict(test.state, authenticated=payload['correct'] and not test.state['locked'])
                if action == 'mutate':
                    test.mutations.append(payload)
                if action == 'token_create':
                    test.mutations.append(payload)
                    return {'token': 'A' * 43}
                if action == 'token_revoke':
                    test.mutations.append(payload)
                return dict(test.state)

        self.server = AdminServer(('127.0.0.1', 0), TestHandler)
        self.server.slots = threading.BoundedSemaphore(4)
        self.server.authority = 'admin.example.test'
        self.server.secret = secrets.token_bytes(32)
        salt = b'\x11'*16
        self.server.credentials = ('administrator', salt, password_hash('correct password', salt))
        self.server.auth_serial = threading.Lock()
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def request(self, method, route, *, raw=False, **kwargs):
        headers = {'Host': self.server.authority, 'X-Forwarded-For': '203.0.113.42',
                   'X-Forwarded-Proto': 'https'}
        headers.update(kwargs.pop('headers', {}))
        conn = http.client.HTTPConnection(*self.server.server_address, timeout=5)
        try:
            conn.request(method, route, headers=headers, **kwargs)
            with conn.getresponse() as result:
                body = result.read()
                return result.status, result.getheaders(), body if raw else body.decode()
        finally:
            conn.close()

    def post(self, route, token, values, origin='https://admin.example.test'):
        headers = {'Origin': origin, 'Cookie': token, 'Content-Type': 'application/x-www-form-urlencoded'}
        return self.request('POST', route, headers=headers, body=urlencode(values))

    def cookies_and_csrf(self, status_headers_body, name):
        status, headers, body = status_headers_body
        self.assertEqual(status, 200)
        cookie = next(value for key, value in headers if key.lower() == 'set-cookie' and value.startswith(name + '='))
        self.assertTrue(all(part in cookie for part in ('Path=/', 'Secure', 'HttpOnly', 'SameSite=Strict')))
        csrf = re.search(r'name="csrf" value="([a-f0-9]{64})"', body)[1]
        return cookie.split(';', 1)[0], csrf

    def sign_in(self):
        cookie, csrf = self.cookies_and_csrf(self.request('GET', '/login'), LOGIN)
        return self.post('/login', cookie, {'csrf': csrf, 'username': 'administrator', 'password': 'correct password'})

    def test_favicon_is_available_before_login_and_used_after_login(self):
        _, headers, login = self.request('GET', '/login')
        icon_link = '<link rel="icon" type="image/png" href="/favicon.png">'
        self.assertIn(icon_link, login)
        self.assertIn("img-src 'self'", dict(headers)['Content-Security-Policy'])
        status, headers, icon = self.request('GET', '/favicon.png', raw=True)
        self.assertEqual(status, 200)
        self.assertEqual(dict(headers)['Content-Type'], 'image/png')
        self.assertTrue(icon.startswith(b'\x89PNG\r\n\x1a\n'))
        self.assertEqual(self.request('GET', '/favicon.png', headers={'Host': 'other.example.test'})[0], 403)

        _, headers, _ = self.sign_in()
        session = next(value.split(';', 1)[0] for key, value in headers
                       if key.lower() == 'set-cookie' and value.startswith(SESSION + '='))
        status, _, dashboard_html = self.request('GET', '/ips', headers={'Cookie': session})
        self.assertEqual(status, 200)
        self.assertIn(icon_link, dashboard_html)

    def test_origin_host_and_forwarded_ip(self):
        status, response_headers, _ = self.request('GET', '/login')
        self.assertEqual(status, 200)
        self.assertIn(('Referrer-Policy', 'same-origin'), response_headers)
        for headers in [{'Host': 'other.example.test'}, {'X-Forwarded-For': '203.0.113.42, 127.0.0.1'},
                        {'X-Forwarded-Proto': 'http'}, {'X-Forwarded-Proto': 'https, http'}]:
            self.assertEqual(self.request('GET', '/login', headers=headers)[0], 403)
        token, csrf = self.cookies_and_csrf(self.request('GET', '/login'), LOGIN)
        form = {'csrf': csrf, 'username': 'administrator', 'password': 'incorrect'}
        self.assertEqual(self.post('/login', token, form, 'https://other.example.test')[0], 403)
        self.assertEqual(self.post('/login', token, form, 'null')[0], 403)
        self.assertEqual(self.state['failures'], 0)

    def test_lock_and_session_epoch(self):
        result, headers, _ = self.sign_in()
        self.assertEqual(result, 303)
        session = next(value.split(';', 1)[0] for key, value in headers if key.lower() == 'set-cookie' and value.startswith(SESSION + '='))
        for expected in [401, 401, 401, 423]:
            token, csrf = self.cookies_and_csrf(self.request('GET', '/login'), LOGIN)
            form = {'csrf': csrf, 'username': 'administrator', 'password': 'incorrect'}
            self.assertEqual(self.post('/login', token, form)[0], expected)
        self.assertEqual(self.request('GET', '/keys', headers={'Cookie': session})[0], 423)
        self.state.update(locked=False, epoch=3, failures=0)
        self.assertEqual(self.request('GET', '/keys', headers={'Cookie': session})[0], 303)

    def test_add_my_ip_uses_verified_client_not_submitted_address(self):
        _, headers, _ = self.sign_in()
        session = next(value.split(';', 1)[0] for key, value in headers if key.lower() == 'set-cookie' and value.startswith(SESSION + '='))
        status, _, body = self.request('GET', '/ips', headers={'Cookie': session})
        self.assertEqual(status, 200)
        self.assertIn('Add my IP', body)
        csrf = re.search(r'name="csrf" value="([a-f0-9]{64})"', body)[1]
        form = {'csrf': csrf, 'revision': '1', 'page': 'ips', 'action': 'add_my_ip', 'cidr': '192.0.2.9/32'}
        self.assertEqual(self.post('/policy', session, form)[0], 303)
        self.assertEqual(self.mutations, [{'revision': 1, 'epoch': 1, 'action': 'add_source', 'data': {'cidr': '203.0.113.42/32'}}])

    def test_key_comment_html_escaped(self):
        import ipaddress
        snapshot = dict(self.state, keys=[{'state': 'active', 'id': 'k1', 'public_key': 'ssh-ed25519 AAA <script>',
                                           'fingerprint': 'SHA256:test', 'created_at': self.now, 'last_used_at': None}])
        output = dashboard(snapshot, 'keys', 'token', 'active', ipaddress.ip_address('203.0.113.42'))
        self.assertIn('&lt;script&gt;', output)
        self.assertNotIn('<script>', output)

    def test_create_and_revoke_mcp_token(self):
        _, headers, _ = self.sign_in()
        session = next(value.split(';', 1)[0] for key, value in headers
                       if key.lower() == 'set-cookie' and value.startswith(SESSION + '='))
        self.state['mcp_tokens'] = [{'id': 'example-id', 'label': 'Existing client', 'created_at': self.now,
                                    'expires_at': None, 'revoked_at': None}]
        self.assertEqual(self.request('GET', '/mcp', headers={'Cookie': session})[0], 404)
        status, _, text = self.request('GET', '/mcp-server', headers={'Cookie': session})
        self.assertEqual(status, 200)
        self.assertIn('Existing client', text)
        self.assertIn('Never', text)
        csrf = re.search(r'name="csrf" value="([a-f0-9]{64})"', text)[1]
        form = {'csrf': csrf, 'revision': '1', 'page': 'mcp-server', 'action': 'create_mcp_token',
                'label': 'Automation', 'expires': ''}
        status, headers, content = self.post('/policy', session, form)
        self.assertEqual(status, 201)
        self.assertIn(('Cache-Control', 'no-store'), headers)
        self.assertIn('A' * 43, content)
        self.assertIn('href="/mcp-server"', content)
        self.assertEqual(self.mutations[-1], {'label': 'Automation', 'epoch': 1, 'expires_at': None})
        self.assertNotIn('A' * 43, self.request('GET', '/mcp-server', headers={'Cookie': session})[2])
        form['expires'] = '2099-01-02T03:04'
        self.assertEqual(self.post('/policy', session, form)[0], 201)
        self.assertEqual(self.mutations[-1]['expires_at'], 4071006240)
        form['expires'] = '2000-01-01T00:00'
        self.assertEqual(self.post('/policy', session, form)[0], 409)
        form = {'csrf': csrf, 'revision': '1', 'page': 'mcp-server', 'action': 'revoke_mcp_token', 'id': 'example-id'}
        status, headers, _ = self.post('/policy', session, form)
        self.assertEqual(status, 303)
        self.assertIn(('Location', '/mcp-server'), headers)
        self.assertEqual(self.mutations[-1], {'id': 'example-id', 'epoch': 1})


if __name__ == '__main__':
    unittest.main()
