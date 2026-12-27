import hashlib
import json
from pathlib import Path
import tempfile
import time
import unittest

from starlette.testclient import TestClient

from mcp_service import app_for


class ManagedInventoryTest(unittest.TestCase):
    def test_managed_tokens_expire_and_do_not_fall_back_to_legacy_grants(self):
        token = 'B' * 43
        digest = hashlib.sha256(token.encode()).hexdigest()
        policy = {'gateway': {'host': '192.168.1.1', 'port': 22, 'user': 'jump'},
                  'mcp_hosts': ['192.168.1.1'], 'targets': []}
        with tempfile.TemporaryDirectory() as work:
            tokens = Path(work) / 'tokens.json'
            legacy = Path(work) / 'legacy.json'
            legacy.write_text(json.dumps([{'agent': 'legacy', 'sha256': digest, 'aliases': ['app']}]))
            app = app_for(policy, legacy, 19100, external_authority='mcp.example.test:19100',
                          managed_tokens=tokens)
            headers = {'Authorization': f'Bearer {token}', 'Accept': 'application/json, text/event-stream'}
            with TestClient(app, base_url='https://mcp.example.test:19100') as client:
                for expiry, expected in ((None, 200), (int(time.time()) - 1, 401)):
                    tokens.write_text(json.dumps([{'sha256': digest, 'expires_at': expiry}]))
                    response = client.post('/mcp', headers=headers, json={
                        'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {},
                    })
                    self.assertEqual(response.status_code, expected)
                tokens.write_text('[]')
                self.assertEqual(client.post('/mcp', headers=headers, json={
                    'jsonrpc': '2.0', 'id': 1, 'method': 'tools/list', 'params': {},
                }).status_code, 401)

    def test_existing_bearer_gets_dynamic_inventory(self):
        token = 'A' * 43
        allowed = True
        snapshot = []
        policy = {"gateway":{"host":"192.168.1.1","port":6734,"user":"jump"},
                  "mcp_hosts":["192.168.1.1"],"targets":[]}
        def inventory(_scope):
            if not allowed:
                raise PermissionError()
            return {"targets":snapshot}

        with tempfile.TemporaryDirectory() as work:
            grants = Path(work) / 'grants.json'
            grant = {"agent":"demo","sha256":hashlib.sha256(token.encode()).hexdigest(),"aliases":["legacy"]}
            grants.write_text(json.dumps([grant]))
            app = app_for(policy, grants, 443, proxy_authority='mcp.example.test', inventory_reader=inventory)
            headers = {'Authorization': f'Bearer {token}', 'Accept': 'application/json, text/event-stream'}
            with TestClient(app, base_url='https://mcp.example.test') as client:
                def post(method, params, supplied=headers):
                    return client.post('/mcp', headers=supplied, json={
                        'jsonrpc':'2.0','id':1,'method':method,'params':params,
                    })
                self.assertEqual(post('initialize', {'protocolVersion':'2025-11-25','capabilities':{},
                                                     'clientInfo': {'name':'test','version':'1'}}).status_code, 200)
                tools = {'name':'list_destinations','arguments':{}}
                snapshot += [{'alias':'new','address':'8.8.8.8','port':2200,'user':'ops'}]
                endpoint = post('tools/call',tools).json()['result']['structuredContent']['targets']
                self.assertEqual(endpoint, [{'alias':'new','host':'8.8.8.8','port':2200,'username':'ops'}])
                snapshot.clear()
                self.assertEqual(post('tools/call',tools).json()['result']['structuredContent']['targets'],[])
                grant.pop('aliases')
                grants.write_text(json.dumps([grant]))
                self.assertEqual(post('tools/call',tools).status_code,200)
                self.assertEqual(post('tools/call',tools,{'Accept': headers['Accept']}).status_code,401)
                allowed = False
                self.assertEqual(post('tools/call',tools).status_code,403)
                allowed = True
                grants.write_text('[]')
                self.assertEqual(post('tools/call',tools).status_code,401)


if __name__ == '__main__':
    unittest.main()
