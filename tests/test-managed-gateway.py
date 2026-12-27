"""Exercise the actual managed-gateway entry point through its Unix control socket."""
import base64
import json
import subprocess
import time
import uuid


def docker(*args, **opts):
    return subprocess.run(['docker', *args], text=True, capture_output=True, timeout=25, check=True, **opts).stdout.strip()


def main():
    name = 'gateway-admin-smoke-' + uuid.uuid4().hex[:8]
    worker = name + '-mcp'
    volume = name + '-control'
    bootstrap = """mkdir -p /config /control /state; ssh-keygen -q -t ed25519 -N '' -f /tmp/lab;
    python3 -c 'from pathlib import Path; import json; k=Path("/tmp/lab.pub").read_text().strip(); Path("/config/config.yaml").write_text(json.dumps({"ssh":{"allowed_sources":["192.0.2.2/32"],"public_keys":[k]},"targets":[{"alias":"initial","address":"192.168.10.2","port":22,"user":"ops"}]}))';
    exec python3 /app/managed_gateway.py"""
    rpc_script = r"""import json, socket, sys
with socket.socket(socket.AF_UNIX) as s:
 s.settimeout(8)
 s.connect('/control/admin.sock')
 s.sendall(sys.argv[1].encode()+b'\n')
 print(s.makefile("r").readline(),end='')
"""
    text = base64.b64encode(rpc_script.encode()).decode()
    def rpc(method, **payload):
        command = f'import base64; exec(base64.b64decode("{text}"))'
        result = docker('exec', name, 'python3', '-c',command, json.dumps(dict(action=method,payload=payload)))
        return json.loads(result)

    http_probe = """
import http.client, json, sys
token, source = sys.argv[1:]
headers = {"Host": "mcp.example.test", "X-Forwarded-For": source, "X-Forwarded-Proto": "https",
           "Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
if token:
    headers["Authorization"] = "Bearer " + token
client = http.client.HTTPConnection("127.0.0.1", 18443, timeout=5)
client.request("POST", "/mcp", json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "list_destinations", "arguments": {}}}), headers)
response = client.getresponse()
assert response.getheader("Cache-Control") == "no-store"
print(json.dumps([response.status, json.loads(response.read()) if response.status == 200 else None]))
"""
    def inventory(token='', source='192.168.10.8'):
        return json.loads(docker('exec', worker, 'python3', '-c', http_probe, token, source))

    worker_launcher = None
    launcher = subprocess.Popen(['docker','run','-d','--name',name,'--init','--cap-add','NET_ADMIN',
                                 '-e','GATEWAY_BIND_IP=192.168.0.10', '-e','SSH_PORT=6734',
                                 '-e','GATEWAY_PUBLIC_IP=93.184.216.34', '-v',volume + ':/control',
                                 '--entrypoint','sh','ssh-gateway:admin','-ec',bootstrap],
                                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        try:
            for _ in range(25):
                try:
                    initial = rpc('snapshot')['result']
                    break
                except (KeyError, subprocess.CalledProcessError):
                    time.sleep(.2)
            else:
                raise RuntimeError('Gateway did not start')
            worker_launcher = subprocess.Popen(
                ['docker', 'run', '-d', '--name', worker, '--user', '20001:20001', '--cap-drop', 'ALL',
                 '-v', volume + ':/control:ro', '-e', 'GATEWAY_BIND_IP=192.168.0.10',
                 '-e', 'MCP_HOST=mcp.example.test', '--entrypoint', 'python3',
                 'ssh-gateway:admin', '/app/mcp_proxy_worker.py'],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            for _ in range(25):
                try:
                    assert inventory()[0] == 401
                    break
                except subprocess.CalledProcessError:
                    time.sleep(.2)
            else:
                raise RuntimeError('MCP listener did not start')
            started = docker('inspect', '-f', '{{.State.StartedAt}}', name, worker)
            with_epoch = dict(epoch=initial['epoch'])
            result = rpc('mutate',revision=initial['revision'],**with_epoch, **{
                'action': 'save_target','data': {'alias':'new','address':'8.8.8.8','port':2200,'user':'ops'},
            })
            assert result['ok'], result
            revision = result['result']['revision']
            rules = docker('exec',name,'nft','list','table','inet','ssh_gateway')
            assert '8.8.8.8 tcp dport 2200' in rules and 'policy drop' in rules
            for host in ('192.168.0.10', '93.184.216.34'):
                loop = rpc('mutate', revision=revision, **with_epoch, **{
                    'action': 'save_target', 'data': {'alias':'loop', 'address':host,'port':6734,'user':'ops'},
                })
                assert not loop['ok'] and 'own published SSH endpoint' in loop['error'], loop
            created = rpc('token_create', **with_epoch, label='agent', expires_at=None)['result']
            token = created['token']
            assert created['expires_at'] is None
            assert inventory(token)[0] == 403
            result = rpc('mutate', revision=revision, **with_epoch, **{
                'action': 'add_source', 'data': {'cidr': '192.168.10.8/32'},
            })
            assert result['ok'], result
            revision = result['result']['revision']
            status, body = inventory(token)
            assert status == 200 and [x['alias'] for x in body['result']['structuredContent']['targets']] == ['initial', 'new']
            assert inventory(token, '192.168.10.9')[0] == 403
            assert inventory('A' * 43)[0] == 401
            rules = docker('exec', name, 'nft', 'list', 'table', 'inet', 'ssh_gateway')
            assert '192.168.10.8' in rules
            docker('exec', name, 'ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', '/tmp/second')
            second = docker('exec', name, 'cat', '/tmp/second.pub')
            result = rpc('mutate', revision=revision, **with_epoch, **{
                'action': 'add_key', 'data': {'public_key': second},
            })
            assert result['ok'], result
            revision = result['result']['revision']
            active_keys = docker('exec', name, 'sh', '-ec', 'cat /run/gateway/policy-*/jump.pub')
            assert second.split()[1] in active_keys and '192.168.10.8/32' in active_keys
            listing = rpc('snapshot')['result']['mcp_tokens']
            assert listing[0]['label'] == 'agent' and 'token' not in listing[0]
            assert rpc('token_revoke', **with_epoch, id=created['id'])['ok']
            assert inventory(token)[0] == 401
            expired = rpc('token_create', **with_epoch, label='expiring', expires_at=int(time.time()) + 4)['result']
            assert inventory(expired['token'])[0] == 200
            time.sleep(4)
            assert inventory(expired['token'])[0] == 401
            for _ in range(4):
                status=rpc('login',correct=False)['result']
            assert status['locked']
            assert not rpc('mutate',revision=revision,**with_epoch, **{
                'action':'remove_target','data':{'alias':'new'},
            })['ok']
            docker('exec',name,'python3','/app/managed_gateway.py','reset-login')
            assert not rpc('snapshot')['result']['locked']
            assert docker('inspect', '-f', '{{.State.StartedAt}}', name, worker) == started
            new_epoch = rpc('snapshot')['result']['epoch']
            valid = rpc('token_create', epoch=new_epoch, label='still-active', expires_at=None)['result']['token']
            assert inventory(valid)[0] == 200
            docker('kill', name)
            assert inventory(valid)[0] == 503
            print('PASS live SSH source/key policy, self-loop rejection, MCP inventory and token lifecycle, login lock, and fail-closed gateway stop.')
        except Exception:
            completion = subprocess.run(['docker','logs',name],text=True,capture_output=True,timeout=10)
            print(completion.stdout,completion.stderr)
            worker_log = subprocess.run(['docker','logs',worker],text=True,capture_output=True,timeout=10)
            print(worker_log.stdout, worker_log.stderr)
            raise
    finally:
        try:
            subprocess.run(['docker', 'rm', '-f', name, worker], capture_output=True, timeout=25)
            subprocess.run(['docker', 'volume', 'rm', volume], capture_output=True, timeout=25)
        finally:
            launcher.terminate()
            launcher.wait(timeout=5)
            if worker_launcher is not None:
                worker_launcher.terminate()
                worker_launcher.wait(timeout=5)


if __name__ == '__main__':
    main()
