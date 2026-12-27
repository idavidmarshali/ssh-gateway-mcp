"""Run the SSH listener, administration socket and access expiry job."""
import fcntl
from ipaddress import IPv4Address
import json
import logging
import os
from pathlib import Path
import signal
import socket
import socketserver
import struct
import sys
import threading

from admin_ssh import Gateway
from admin_state import PolicyStore, effective_policy
from runtime import STATE, container_interface, public_address, published_port, read_config, state_directory


CONTROL = Path("/control")
SOCKET = CONTROL / "admin.sock"
MCP_SOCKET = CONTROL / "mcp.sock"
LEGACY_SNAPSHOTS = (CONTROL / "inventory.json", CONTROL / "tokens.json")
LEGACY_TOKENS = Path("/config/inventory-grants.json")
MCP_ID = 20001
ADMIN_ID = 20003
MAX_REQUEST = 1024 * 1024
LOG = logging.getLogger("gateway-admin")


class Control(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 8

    def __init__(self, path, store, gateway, *, mcp=False):
        self.store = store
        self.gateway = gateway
        self.mcp = mcp
        super().__init__(str(path), InventoryHandler if mcp else Handler)

    def verify_request(self, request, address):
        _, uid, _ = struct.unpack("3i", request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        return uid == MCP_ID if self.mcp else uid in {0, ADMIN_ID}


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(8)
        _, uid, _ = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        store = self.server.store
        try:
            raw = self.rfile.readline(MAX_REQUEST + 1)
            if not raw or len(raw) > MAX_REQUEST:
                return
            request = json.loads(raw)
            action = request["action"]
            payload = request["payload"]
            if action == "snapshot":
                result = {**store.snapshot(), **store.status(),
                          "mcp_tokens": [{**row, 'label': row['name']} for row in store.tokens()]}
            elif action == "login" and type(payload.get("correct")) is bool:
                result = store.login_attempt(payload["correct"])
            elif action in {"mutate", "token_create", "token_revoke"}:
                # The UI supplies the epoch of the authenticated session. Mutations
                # from a session invalidated by a global lock are rejected.
                expected = payload["epoch"]
                if type(expected) is not int:
                    raise ValueError("Your admin session is no longer active")
                if action == 'token_create':
                    result = store.create_token(payload['label'], payload['expires_at'], expected_epoch=expected)
                elif action == 'token_revoke':
                    result = store.revoke_token(payload['id'], expected_epoch=expected)
                else:
                    result = store.mutate(payload["revision"], payload["action"], payload["data"],
                                          expected_epoch=expected)
            elif action == "reset-login" and uid == 0:
                result = store.reset_login_lock()
            else:
                raise ValueError("Invalid control request")
            reply = {"ok": True, "result": result}
        except (ValueError, KeyError, TypeError) as error:
            reply = {"ok": False, "error": str(error)}
        except Exception:
            LOG.exception("Control request failed")
            reply = {"ok": False, "error": "The gateway could not apply the request."}
        self.wfile.write(json.dumps(reply).encode() + b"\n")


class InventoryHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.request.settimeout(4)
        try:
            raw = self.rfile.readline(512)
            if not raw.endswith(b"\n"):
                return
            request = json.loads(raw)
            targets = self.server.store.authorize_inventory(
                IPv4Address(request["source"]), request["digest"],
                ready=lambda: not self.server.gateway.closed,
            )
            reply = {"status": 200, "targets": targets} if targets is not None else {"status": 401}
        except PermissionError:
            reply = {"status": 403}
        except (ValueError, KeyError, TypeError, OSError):
            reply = {"status": 503}
        try:
            self.wfile.write(json.dumps(reply).encode() + b"\n")
        except OSError:
            pass


def serve():
    bind = IPv4Address(os.environ["GATEWAY_BIND_IP"])
    public = public_address(os.environ.get("GATEWAY_PUBLIC_IP"))
    own_addresses = {str(address) for address in (bind, public) if address and not address.is_unspecified}
    ssh_port = published_port("SSH_PORT", 2222)
    state_directory(STATE)
    CONTROL.mkdir(exist_ok=True)
    CONTROL.chmod(0o755)
    with (STATE / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for path in (SOCKET, MCP_SOCKET, *LEGACY_SNAPSHOTS):
            path.unlink(missing_ok=True)
        store = PolicyStore(STATE / "admin.sqlite")
        if not store.tokens_seeded():
            grants = json.loads(LEGACY_TOKENS.read_text()) if LEGACY_TOKENS.exists() else []
            store.seed_tokens(grants)
        if not store.seeded():
            store.seed(*read_config())
        initial = store.expire()
        gateway = Gateway(container_interface(effective_policy(initial)[2]),
                          store.usage_context, store.record_use)

        def activate(snapshot):
            sources, keys, targets = effective_policy(snapshot)
            if any(row["address"] in own_addresses and row["port"] == ssh_port for row in targets):
                raise ValueError("A destination cannot be the gateway's own published SSH endpoint")
            container_interface(targets)
            gateway.activate(list(map(str, sources)), keys, targets)

        store.activate = activate
        activate(initial)
        control = Control(SOCKET, store, gateway)
        inventory = Control(MCP_SOCKET, store, gateway, mcp=True)
        for server, path, group in ((control, SOCKET, ADMIN_ID), (inventory, MCP_SOCKET, MCP_ID)):
            os.chown(path, 0, group)
            path.chmod(0o660)
            threading.Thread(target=server.serve_forever, daemon=True).start()
        stopped = threading.Event()

        def janitor():
            while not stopped.wait(60):
                try:
                    store.expire()
                except Exception:
                    LOG.exception("Access expiry failed. Closing SSH access")
                    gateway.close()
                    return

        thread = threading.Thread(target=janitor, daemon=True)
        thread.start()

        def shutdown(_signum, _frame):
            raise SystemExit(0)

        signal.signal(signal.SIGTERM, shutdown)
        signal.signal(signal.SIGINT, shutdown)
        try:
            gateway.serve_forever()
            raise RuntimeError("SSH listener closed; restarting gateway")
        finally:
            stopped.set()
            gateway.close()
            for server, path in ((inventory, MCP_SOCKET), (control, SOCKET)):
                server.shutdown()
                server.server_close()
                path.unlink(missing_ok=True)


def reset_login():
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(8)
        client.connect(str(SOCKET))
        client.sendall(b'{"action":"reset-login","payload":{}}\n')
        response = json.loads(client.makefile("rb").readline(MAX_REQUEST))
        if not response["ok"]:
            raise SystemExit("Admin login could not be unlocked")
    print("Admin login unlocked. Previous sessions remain invalid.")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    if sys.argv[1:] == ["reset-login"]:
        reset_login()
    elif not sys.argv[1:]:
        serve()
    else:
        raise SystemExit("Usage: managed_gateway.py [reset-login]")
