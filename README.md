# SSH Gateway

One SSH jump point for servers across networks, with a web panel for managing access and a read-only MCP inventory for agents. An agent discovers a server through MCP and connects using standard SSH ProxyJump. The gateway checks source IPs, SSH keys, and exact destination IP-and-port pairs. Each destination checks its own SSH credentials.

![Agent discovery and SSH connection paths](assets/architecture.svg)

## Run it

Use a Linux Docker host with Compose and an OpenResty HTTPS virtual host on the same machine.

```sh
cp .env.example .env
cp config/config.example.yaml config/config.yaml
cp config/inventory-grants.example.json config/inventory-grants.json
docker compose build gateway
```

Set the gateway addresses and hostname in `.env`. Add your source IP, SSH public key, and destinations in `config/config.yaml`. The gateway imports that file on first start and stores later edits in its state volume.

```sh
install -d -m 0700 admin
umask 077
docker run --rm -it --network none -v "$PWD/admin:/out" \
  --entrypoint sh ssh-gateway:admin \
  -ec 'python3 /app/admin_ui.py make-credentials operator > /out/credentials.json'
sudo chgrp 20003 admin/credentials.json
sudo chmod 0640 admin/credentials.json
sudo sh scripts/mcp-tls.sh
docker compose up -d --no-build --pull never
```

Include [the proxy locations](proxy/gateway.locations.conf) in your OpenResty HTTPS virtual host. Place the files from `proxy/client/` at the paths used in that file and reload OpenResty after validating its configuration. If a CDN proxies requests, configure OpenResty to trust the client-IP header only from the CDN's known peers. The admin panel uses loopback HTTP. The MCP upstream uses loopback mutual TLS.

## Connect an agent

Create a random URL-safe bearer token with `python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`. Store the token in the agent's secret environment, and add its lowercase SHA-256 digest to `config/inventory-grants.json` as `[{"agent":"agent-name","sha256":"DIGEST"}]`. The digest is computed from the token text with zero trailing newlines. Give the MCP process read access to that file through group `20001` and mode `0640`.

Point the MCP client at `https://gateway.example.com/mcp` and send the bearer token. Use `list_destinations` or `lookup_destination` for the jump and destination details. SSH access still needs the operator's key and a source IP allowed by the gateway.

```sh
ssh -J jump@gateway.example.com:2222 ops@192.168.1.20
```

![Web panel manages gateway policy and the live MCP inventory](assets/access-management.svg)

The web panel manages destinations, public keys, and source IPs. **Add my IP** uses the proxy-verified client address. Keys and source entries expire after seven days without a successful forward. Four consecutive failed admin sign-ins lock the panel. Run `docker compose exec -T gateway python3 /app/managed_gateway.py reset-login` on the host to unlock it.
