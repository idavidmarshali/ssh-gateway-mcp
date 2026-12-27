"""Managed MCP inventory over proxied HTTP or direct HTTPS."""

from asyncio import to_thread
from ipaddress import IPv4Address
import json
import os
import socket

import uvicorn

from mcp_service import GRANTS, app_for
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

    def authorized_inventory(scope, digest):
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
        request = {"source": str(original), "digest": digest}
        with socket.socket(socket.AF_UNIX) as connection:
            connection.settimeout(4)
            connection.connect("/control/mcp.sock")
            connection.sendall(json.dumps(request).encode() + b"\n")
            with connection.makefile("rb") as response:
                reply = json.loads(response.readline(256 * 1024))
        status = reply["status"]
        if status == 403:
            raise PermissionError("Source address is not allowed")
        if status == 401:
            return None
        if status != 200:
            raise ValueError("Gateway policy is unavailable")
        return reply["targets"]

    async def authorize(scope, digest):
        return await to_thread(authorized_inventory, scope, digest)

    inventory = app_for(policy, GRANTS, bind_port, external_authority=authority,
                        authorize=authorize)
    uvicorn.run(inventory, host=bind, port=bind_port, proxy_headers=False, **tls,
                access_log=False, log_level="warning", ws="none", limit_concurrency=32,
                timeout_keep_alive=5)


if __name__ == "__main__":
    main()
