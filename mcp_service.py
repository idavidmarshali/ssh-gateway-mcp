"""Read-only HTTPS MCP inventory for the SSH jump gateway."""

from contextvars import ContextVar
from hashlib import sha256
from hmac import compare_digest
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import time
from typing import TypedDict

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.responses import Response
import uvicorn


GRANTS = Path("/config/inventory-grants.json")
POLICY = Path("/run/gateway/inventory.json")
TLS = Path("/run/mcp")
MCP_PORT = 8443
MAX_JSON_SIZE = 256 * 1024
ID = re.compile(r"[a-zA-Z0-9_.-]{1,63}")
ALIAS = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
TOKEN_DIGEST = re.compile(r"[a-f0-9]{64}")
AUTHORIZATION = re.compile(rb"(?i:Bearer) ([a-zA-Z0-9_-]{43})")


class Endpoint(TypedDict):
    alias: str
    host: str
    port: int
    username: str


class Inventory(TypedDict):
    jump: Endpoint
    targets: list[Endpoint]


class Lookup(TypedDict):
    jump: Endpoint
    target: Endpoint


def unique_fields(pairs):
    values = {}
    for key, value in pairs:
        if key in values:
            raise ValueError("Duplicate JSON field")
        values[key] = value
    return values


def read_json(path):
    with path.open("rb") as file:
        payload = file.read(MAX_JSON_SIZE + 1)
    if len(payload) > MAX_JSON_SIZE:
        raise ValueError("JSON file too large")
    return json.loads(payload.decode("utf-8"), object_pairs_hook=unique_fields)


def load_grants(path, targets, *, all_targets=False):
    rows = read_json(path)
    if not isinstance(rows, list):
        raise ValueError("MCP grants must be an array")
    grants = {}
    agents = set()
    for row in rows:
        fields = {"agent", "sha256"}
        valid_fields = (fields, fields | {"aliases"}) if all_targets else (fields | {"aliases"},)
        if not isinstance(row, dict) or row.keys() not in valid_fields:
            raise ValueError("Invalid MCP grant fields")
        name, digest, scope = row["agent"], row["sha256"], row.get("aliases")
        if (not isinstance(name, str) or not ID.fullmatch(name) or name in agents
                or not isinstance(digest, str) or not TOKEN_DIGEST.fullmatch(digest) or digest in grants):
            raise ValueError("Invalid or duplicate MCP credential")
        if scope is not None or not all_targets:
            if (not isinstance(scope, list) or (not scope and not all_targets)
                    or any(not isinstance(alias, str) or not ALIAS.fullmatch(alias) for alias in scope)
                    or len(set(scope)) != len(scope)):
                raise ValueError("Invalid MCP scope")
        agents.add(name)
        grants[digest] = frozenset(targets if all_targets else targets.keys() & set(scope))
    return grants


def app_for(policy, grants_path, published_port, *, proxy_authority=None, inventory_reader=None,
            external_authority=None, managed_tokens=None, authorize=None):
    gateway = policy["gateway"]
    host = str(IPv4Address(gateway["host"]))
    configured_hosts = policy["mcp_hosts"]
    if not isinstance(configured_hosts, list) or not 1 <= len(configured_hosts) <= 2:
        raise ValueError("Invalid MCP hosts")
    approved_hosts = [str(IPv4Address(address)) for address in configured_hosts]
    if host not in approved_hosts or len(set(approved_hosts)) != len(approved_hosts):
        raise ValueError("Invalid MCP hosts")
    if external_authority is not None:
        authorities = [external_authority]
        if ':' not in external_authority:
            authorities.append(f'{external_authority}:443')
    elif proxy_authority is not None:
        authorities = [proxy_authority, f"{proxy_authority}:443"]
    else:
        authorities = [f"{address}:{published_port}" for address in approved_hosts]
        if published_port == 443:
            authorities.extend(approved_hosts)
    jump = Endpoint(alias="jump", host=host, port=gateway["port"], username=gateway["user"])
    def endpoints(rows):
        return {
            row["alias"]: Endpoint(alias=row["alias"], host=row["address"], port=row["port"], username=row["user"])
            for row in rows
        }

    static_targets = endpoints(policy["targets"])
    allowed = ContextVar("approved_inventory", default=None)
    security = TransportSecuritySettings(allowed_hosts=authorities)
    server = FastMCP("SSH Gateway Inventory", stateless_http=True, json_response=True,
                     log_level="WARNING", max_request_body_size=16384, transport_security=security)
    read_only = ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                idempotentHint=True, openWorldHint=False)

    @server.tool(annotations=read_only)
    async def list_destinations() -> Inventory:
        """List approved destinations and the jump server for OpenSSH ProxyJump (-J)."""
        targets = allowed.get() or {}
        return {"jump": jump, "targets": [targets[alias] for alias in sorted(targets)]}

    @server.tool(annotations=read_only)
    async def lookup_destination(alias: str) -> Lookup | None:
        """Get a permitted target's exact SSH address, username and port plus its jump server."""
        target = (allowed.get() or {}).get(alias)
        if target is not None:
            return {"jump": jump, "target": target}
        return None

    protocol = server.streamable_http_app()
    expected_hosts = {value.encode("ascii") for value in authorities}

    async def app(scope, receive, send):
        if scope["type"] != "http":
            await protocol(scope, receive, send)
            return
        async def send_uncached(message):
            if message["type"] == "http.response.start":
                headers = [(key, value) for key, value in message["headers"] if key.lower() != b"cache-control"]
                message = {**message, "headers": [*headers, (b"cache-control", b"no-store")]}
            await send(message)

        if scope["path"] != "/mcp":
            await Response(status_code=404)(scope, receive, send_uncached)
            return
        headers = scope["headers"]
        hosts = [value for name, value in headers if name == b"host"]
        if len(hosts) != 1 or hosts[0] not in expected_hosts or any(name == b"origin" for name, _ in headers):
            await Response(status_code=403)(scope, receive, send_uncached)
            return
        auth = [value for name, value in headers if name == b"authorization"]
        match = AUTHORIZATION.fullmatch(auth[0]) if len(auth) == 1 else None
        if not match:
            await Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})(scope, receive, send_uncached)
            return
        digest = sha256(match[1]).hexdigest()
        permitted = None
        if authorize is not None:
            try:
                rows = await authorize(scope, digest)
                targets = endpoints(rows) if rows is not None else {}
                permitted = targets if rows is not None else None
            except PermissionError:
                await Response(status_code=403)(scope, receive, send_uncached)
                return
            except (ValueError, KeyError, TypeError, OSError):
                await Response(status_code=503)(scope, receive, send_uncached)
                return
        else:
            try:
                targets = endpoints(inventory_reader(scope)["targets"]) if inventory_reader else static_targets
            except PermissionError:
                await Response(status_code=403)(scope, receive, send_uncached)
                return
            except (ValueError, KeyError, TypeError, OSError):
                await Response(status_code=503)(scope, receive, send_uncached)
                return
            try:
                if managed_tokens is None:
                    grants = load_grants(grants_path, targets, all_targets=inventory_reader is not None)
                else:
                    now = time.time()
                    grants = {row['sha256']: frozenset(targets) for row in read_json(managed_tokens)
                              if row['expires_at'] is None or row['expires_at'] > now}
            except (ValueError, KeyError, TypeError, OSError):
                await Response(status_code=503)(scope, receive, send_uncached)
                return
            for expected, aliases in grants.items():
                if compare_digest(digest, expected):
                    permitted = aliases
        if permitted is None:
            await Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})(scope, receive, send_uncached)
            return
        context_token = allowed.set({alias: targets[alias] for alias in permitted})
        try:
            await protocol(scope, receive, send_uncached)
        finally:
            allowed.reset(context_token)

    return app


def main():
    try:
        port = int(os.environ.get("MCP_PORT", str(MCP_PORT)))
        if not 1 <= port <= 65535:
            raise ValueError("Invalid MCP port")
        app = app_for(read_json(POLICY), GRANTS, port)
    except (ValueError, KeyError, TypeError, OSError):
        raise SystemExit("Invalid inventory configuration") from None
    uvicorn.run(app, host="0.0.0.0", port=MCP_PORT,
                ssl_certfile=str(TLS / "server.crt"), ssl_keyfile=str(TLS / "server.key"),
                proxy_headers=False, access_log=False, log_level="warning",
                ws="none", limit_concurrency=32, timeout_keep_alive=5)


if __name__ == "__main__":
    main()
