"""Loopback HTTPS inventory worker for an mTLS-authenticated reverse proxy."""

from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
import os
import ssl

import uvicorn

from mcp_service import GRANTS, app_for, read_json
from runtime import mcp_sources, private_address, public_address, published_port


def main():
    bind_ip = private_address(os.environ["GATEWAY_BIND_IP"])
    public_ip = public_address(os.environ.get("GATEWAY_PUBLIC_IP"))
    gateway = str(public_ip or bind_ip)
    ssh_port = published_port("SSH_PORT", 2222)
    name = os.environ["MCP_PROXY_HOST"]
    bind_port = published_port("MCP_PORT", 18443)
    policy = {"gateway": {"host": gateway, "port": ssh_port, "user": "jump"},
              "mcp_hosts": [gateway], "targets": []}

    def authorized_inventory(scope):
        forwarded = [value for header, value in scope["headers"] if header == b"x-forwarded-for"]
        client = scope.get("client")
        if not client or client[0] != "127.0.0.1" or len(forwarded) != 1:
            raise PermissionError("Trusted reverse proxy is required")
        try:
            original = IPv4Address(forwarded[0].decode("ascii"))
        except ValueError as error:
            raise PermissionError("Invalid client address") from error
        inventory = read_json(Path("/control/inventory.json"))
        if not any(original in IPv4Network(source) for source in inventory["sources"]):
            raise PermissionError("Source address is not allowed")
        return inventory

    inventory = app_for(policy, GRANTS, 443, proxy_authority=name, inventory_reader=authorized_inventory)
    tls = Path("/tls")
    uvicorn.run(inventory, host="127.0.0.1", port=bind_port, proxy_headers=False,
                ssl_certfile=str(tls / "server.crt"), ssl_keyfile=str(tls / "server.key"),
                ssl_ca_certs=str(tls / "ca.crt"), ssl_cert_reqs=ssl.CERT_REQUIRED,
                access_log=False, log_level="warning", ws="none", limit_concurrency=32,
                timeout_keep_alive=5)


if __name__ == "__main__":
    main()
