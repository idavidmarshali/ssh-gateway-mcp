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
import tempfile
import threading

from admin_ssh import Gateway
from admin_state import PolicyStore, effective_policy
from runtime import STATE, container_interface, mcp_sources, read_config, state_directory


CONTROL = Path("/control")
SOCKET = CONTROL / "admin.sock"
PUBLIC_POLICY = CONTROL / "inventory.json"
TOKEN_POLICY = CONTROL / "tokens.json"
LEGACY_TOKENS = Path("/config/inventory-grants.json")
MCP_ID = 20001
ADMIN_ID = 20003
MAX_REQUEST = 1024 * 1024
LOG = logging.getLogger("gateway-admin")


def publish(snapshot):
    sources, _, targets = effective_policy(snapshot)
    approved_sources = list(map(str, mcp_sources(sources, allow_public=True)))
    data = json.dumps({"sources": approved_sources, "targets": targets})
    with tempfile.NamedTemporaryFile(mode="w", dir=CONTROL, delete=False) as handle:
        path = Path(handle.name)
        try:
            handle.write(data)
            handle.flush()
            os.fchmod(handle.fileno(), 0o644)
            os.fsync(handle.fileno())
            path.replace(PUBLIC_POLICY)
        finally:
            path.unlink(missing_ok=True)


def publish_tokens(store):
    with tempfile.NamedTemporaryFile(mode="w", dir=CONTROL, delete=False) as handle:
        path = Path(handle.name)
        try:
            json.dump(store.token_digests(), handle)
            handle.flush()
            os.fchown(handle.fileno(), 0, MCP_ID)
            os.fchmod(handle.fileno(), 0o640)
            os.fsync(handle.fileno())
            path.replace(TOKEN_POLICY)
        finally:
            path.unlink(missing_ok=True)


class Control(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 8

    def __init__(self, path, store):
        self.store = store
        super().__init__(str(path), Handler)

    def verify_request(self, request, address):
        _, uid, _ = struct.unpack("3i", request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        return uid in {0, ADMIN_ID}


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


def serve():
    IPv4Address(os.environ["GATEWAY_BIND_IP"])
    state_directory(STATE)
    CONTROL.mkdir(exist_ok=True)
    CONTROL.chmod(0o755)
    with (STATE / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        SOCKET.unlink(missing_ok=True)
        PUBLIC_POLICY.unlink(missing_ok=True)
        TOKEN_POLICY.unlink(missing_ok=True)
        store = PolicyStore(STATE / "admin.sqlite")
        if not store.tokens_seeded():
            grants = json.loads(LEGACY_TOKENS.read_text()) if LEGACY_TOKENS.exists() else []
            store.seed_tokens(grants)
        store.before_token_commit = lambda: TOKEN_POLICY.unlink(missing_ok=True)
        store.after_token_commit = lambda: publish_tokens(store)
        publish_tokens(store)
        if not store.seeded():
            store.seed(*read_config())
        initial = store.expire()
        gateway = Gateway(container_interface(effective_policy(initial)[2]),
                          store.usage_context, store.record_use)

        def activate(snapshot):
            sources, keys, targets = effective_policy(snapshot)
            container_interface(targets)
            # Withdraw inventory during a rule change. The store restores the
            # preceding snapshot if activation or publishing fails.
            PUBLIC_POLICY.unlink(missing_ok=True)
            gateway.activate(list(map(str, sources)), keys, targets)
        def after_commit(snapshot):
            try:
                publish(snapshot)
            except Exception:
                gateway.close()
                raise

        store.activate = activate
        store.after_commit = after_commit
        activate(initial)
        after_commit(initial)
        control = Control(SOCKET, store)
        os.chown(SOCKET, 0, ADMIN_ID)
        SOCKET.chmod(0o660)
        listener = threading.Thread(target=control.serve_forever, daemon=True)
        listener.start()
        stopped = threading.Event()

        def janitor():
            while not stopped.wait(60):
                try:
                    store.expire()
                except Exception:
                    LOG.exception("Access expiry failed. Closing SSH access")
                    PUBLIC_POLICY.unlink(missing_ok=True)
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
            control.shutdown()
            control.server_close()
            gateway.close()
            SOCKET.unlink(missing_ok=True)
            PUBLIC_POLICY.unlink(missing_ok=True)
            TOKEN_POLICY.unlink(missing_ok=True)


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
