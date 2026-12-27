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

    launcher = subprocess.Popen(['docker','run','-d','--name',name,'--init','--cap-add','NET_ADMIN',
                                 '-e','GATEWAY_BIND_IP=192.168.0.10',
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
            with_epoch = dict(epoch=initial['epoch'])
            result = rpc('mutate',revision=initial['revision'],**with_epoch, **{
                'action': 'save_target','data': {'alias':'new','address':'8.8.8.8','port':2200,'user':'ops'},
            })
            assert result['ok'], result
            exported = json.loads(docker('exec',name,'cat','/control/inventory.json'))
            assert [x['alias'] for x in exported['targets']]==['initial','new']
            rules = docker('exec',name,'nft','list','table','inet','ssh_gateway')
            assert '8.8.8.8 tcp dport 2200' in rules and 'policy drop' in rules
            created = rpc('token_create', **with_epoch, label='agent', expires_at=None)['result']
            assert created['expires_at'] is None
            token_file = docker('exec', name, 'cat', '/control/tokens.json')
            assert created['token'] not in token_file and len(json.loads(token_file)) == 1
            listing = rpc('snapshot')['result']['mcp_tokens']
            assert listing[0]['label'] == 'agent' and 'token' not in listing[0]
            assert rpc('token_revoke', **with_epoch, id=created['id'])['ok']
            assert json.loads(docker('exec', name, 'cat', '/control/tokens.json')) == []
            for _ in range(4):
                status=rpc('login',correct=False)['result']
            assert status['locked']
            assert not rpc('mutate',revision=result['result']['revision'],**with_epoch, **{
                'action':'remove_target','data':{'alias':'new'},
            })['ok']
            docker('exec',name,'python3','/app/managed_gateway.py','reset-login')
            assert not rpc('snapshot')['result']['locked']
            print('PASS managed gateway starts, writes exact rules and live inventory, rejects locked mutations, unlocks through CLI.')
        except Exception:
            completion = subprocess.run(['docker','logs',name],text=True,capture_output=True,timeout=10)
            print(completion.stdout,completion.stderr)
            raise
    finally:
        try:
            docker('rm','-f',name)
        finally:
            launcher.terminate()
            launcher.wait(timeout=5)


if __name__ == '__main__':
    main()
