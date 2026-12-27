"""Managed MCP inventory over proxied HTTP or direct HTTPS."""

from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
import os

import uvicorn

from mcp_service import GRANTS, app_for, read_json
from runtime import public_address, published_port
from service_network import listener, proxy_ip


def main():
    bind_ip = IPv4Address(os.environ["GATEWAY_BIND_IP"])
    public_ip = public_address(os.environ.get("GATEWAY_PUBLIC_IP"))
    gateway = str(public_ip or bind_ip)
    ssh_port = published_port("SSH_PORT", 2222)
    if gateway == '0.0.0.0':
        raise ValueError('Set GATEWAY_PUBLIC_IP when the SSH bind is 0.0.0.0')
    bind, bind_port, authority, proxied, tls = listener('MCP', 18443)
    proxy = proxy_ip() if proxied else None
    policy = {"gateway": {"host": gateway, "port": ssh_port, "user": "jump"},
              "mcp_hosts": [gateway], "targets": []}

    def authorized_inventory(scope):
        client = scope.get("client")
        if not client:
            raise PermissionError("Client address is required")
        try:
            if proxied:
                forwarded = [value for header, value in scope["headers"] if header == b"x-forwarded-for"]
                schemes = [value for header, value in scope["headers"] if header == b"x-forwarded-proto"]
                if client[0] != proxy or len(forwarded) != 1 or schemes != [b'https']:
                    raise PermissionError("Trusted HTTPS reverse proxy is required")
                original = IPv4Address(forwarded[0].decode("ascii"))
            else:
                original = IPv4Address(client[0])
        except ValueError as error:
            raise PermissionError("Invalid client address") from error
        inventory = read_json(Path("/control/inventory.json"))
        if not any(original in IPv4Network(source) for source in inventory["sources"]):
            raise PermissionError("Source address is not allowed")
        return inventory

    inventory = app_for(policy, GRANTS, bind_port, external_authority=authority,
                        inventory_reader=authorized_inventory, managed_tokens=Path('/control/tokens.json'))
    uvicorn.run(inventory, host=bind, port=bind_port, proxy_headers=False, **tls,
                access_log=False, log_level="warning", ws="none", limit_concurrency=32,
                timeout_keep_alive=5)


if __name__ == "__main__":
    main()
