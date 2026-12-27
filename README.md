# SSH Gateway

One SSH jump point for servers across networks, with a web panel for managing access and a read-only MCP inventory for agents. An agent discovers a server through MCP and connects using standard SSH ProxyJump. The gateway checks source IPs, SSH keys, and exact destination IP-and-port pairs. Each destination checks its own SSH credentials.

![Agent discovery and SSH connection paths](assets/architecture.svg)

## Run it

Use a Linux Docker host with Compose. The web panel and MCP can sit behind a reverse proxy or serve HTTPS directly.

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
docker compose up -d --no-build --pull never
```

Set bind addresses and ports in `.env` using `GATEWAY_BIND_IP` / `SSH_PORT`, `ADMIN_BIND_IP` / `ADMIN_PORT`, and `MCP_BIND_IP` / `MCP_PORT`. Set `ADMIN_HOST` and `MCP_HOST` to the names clients use.

- **Reverse proxy** (`BEHIND_REVERSE_PROXY=true`). Terminate HTTPS at the proxy and forward to the admin and MCP HTTP listeners. Both default to loopback. Use [the example proxy locations](proxy/gateway.locations.conf), adjusting upstream addresses to match `.env`. The proxy must overwrite the forwarded client IP and scheme. Set `TRUSTED_PROXY_IP` to the proxy's exact address as seen by the services. TLS certificate settings are ignored in this mode. Keep both HTTP listeners on loopback when the proxy runs on the same host. Use a trusted network if running the proxy on a separate host, since forwarded traffic carries credentials.
- **Direct HTTPS** (`BEHIND_REVERSE_PROXY=false`). Put the certificates and keys in `tls/` and set `ADMIN_TLS_CERT`, `ADMIN_TLS_KEY`, `MCP_TLS_CERT`, and `MCP_TLS_KEY` to their paths inside `/tls`. Make the respective key readable by the admin worker (GID `20003`) or MCP worker (GID `20001`). Connect to each configured port by hostname. Client IPs come from the connection itself.

## Connect an agent

Create a bearer token in the web panel’s **MCP** tab at `/mcp-server`. Choose an expiration date or **Never**. Copy the token when it is displayed and store it in the agent’s secret environment. You can revoke it from the same tab. Existing grants are imported from `config/inventory-grants.json` once when upgrading.

Point the MCP client at `https://gateway.example.com/mcp` and send the bearer token. Use `list_destinations` or `lookup_destination` for the jump and destination details. SSH access still needs the operator's key and a source IP allowed by the gateway.

```sh
ssh -J jump@gateway.example.com:2222 ops@192.168.1.20
```

![Web panel manages gateway policy and the live MCP inventory](assets/access-management.svg)

The web panel manages destinations, public keys, and source IPs. **Add my IP** uses the proxy-verified client address. Keys and source entries expire after seven days without a successful forward. Four consecutive failed admin sign-ins lock the panel. Run `docker compose exec -T gateway python3 /app/managed_gateway.py reset-login` on the host to unlock it.

Saving a source IP, SSH public key, or destination applies the SSH policy immediately. Effective rule changes close existing jump sessions so revoked access cannot continue. MCP token additions and revocations apply to the next request without interrupting SSH. MCP checks the live policy on each request and returns HTTP 503 while the gateway is down. Deploy the gateway and MCP workers from the same image version.

The gateway rejects destinations matching its configured LAN bind or advertised public IP on the published SSH port. Keep additional NAT aliases for that listener out of the destination list.
