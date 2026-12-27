import os
import unittest
from unittest.mock import patch

from service_network import listener, proxy_ip


class ListenerTest(unittest.TestCase):
    def test_reverse_proxy_ignores_certificate_paths(self):
        with patch.dict(os.environ, {'ADMIN_HOST': 'gateway.example.test', 'ADMIN_BIND_IP': '192.0.2.2',
                                     'ADMIN_PORT': '19000', 'ADMIN_TLS_CERT': '/missing/cert',
                                     'ADMIN_TLS_KEY': '/missing/key', 'TRUSTED_PROXY_IP': '192.0.2.1'}, clear=True):
            self.assertEqual(listener('ADMIN', 18444), ('192.0.2.2', 19000, 'gateway.example.test', True, {}))
            self.assertEqual(proxy_ip(), '192.0.2.1')

    def test_direct_mode_requires_both_credentials(self):
        with patch.dict(os.environ, {'BEHIND_REVERSE_PROXY': 'false', 'MCP_HOST': 'gateway.example.test',
                                     'MCP_PORT': '19100', 'MCP_TLS_CERT': '/tls/cert'}, clear=True):
            with self.assertRaisesRegex(ValueError, 'MCP_TLS_KEY'):
                listener('MCP', 18443)
            os.environ['MCP_TLS_KEY'] = '/tls/key'
            self.assertEqual(listener('MCP', 18443), ('127.0.0.1', 19100, 'gateway.example.test:19100', False,
                                                     {'ssl_certfile': '/tls/cert', 'ssl_keyfile': '/tls/key'}))
