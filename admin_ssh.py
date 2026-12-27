"""Managed SSH jump listener with per-connection OpenSSH accounting.

OpenSSH handles the wire protocol and forwarding. Running it with an accepted
TCP socket in inetd mode preserves the real source and makes its log stream
specific to one connection. Debug messages are consumed in memory.
"""

from contextlib import suppress
from dataclasses import dataclass
import ipaddress
import logging
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading

import runtime


LOGGER = logging.getLogger(__name__)
AUTHENTICATED = re.compile(
    r"Accepted publickey for jump from ([0-9.]+) port ([0-9]+) ssh2: "
    r"\S+ (SHA256:[A-Za-z0-9+/]{43})(?: \[postauth\])?"
)
CONNECTED = re.compile(
    r"debug1: channel [0-9]+: connected to ([0-9.]+) port ([0-9]+)(?: \[postauth\])?"
)
MAX_CONNECTIONS = 64


@dataclass(frozen=True)
class Policy:
    sources: tuple
    keys: tuple
    endpoints: frozenset
    config: Path


class Gateway:
    def __init__(self, interface, usage_context, record_use, *, policy_dir=Path("/run/gateway")):
        self.interface = interface
        self.usage_context = usage_context
        self.record_use = record_use
        self.policy_dir = Path(policy_dir)
        self.policy_dir.mkdir(mode=0o755, parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.policy = None
        self.children = set()
        self.closed = False
        self.listener = None
        runtime.state_directory(runtime.STATE)
        self.host_key = runtime.STATE / "ssh_host_ed25519"
        if not os.path.lexists(self.host_key):
            runtime.run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.host_key))
        runtime.validate_private_file(self.host_key)
        Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
        self._firewall((), ())
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.listener.bind((str(interface.ip), runtime.SSH_PORT))
            self.listener.listen(MAX_CONNECTIONS)
            self.listener.settimeout(1)
        except BaseException:
            self.listener.close()
            raise

    def _firewall(self, sources, endpoints, *, check=False):
        rules = runtime.firewall(self.interface, sources, sorted(endpoints), ssh_only=True)
        runtime.run("nft", *(("-c",) if check else ()), "-f", "-", input=rules, capture_output=True)

    def _prepare(self, sources, keys, endpoints):
        directory = Path(tempfile.mkdtemp(prefix="policy-", dir=self.policy_dir))
        try:
            directory.chmod(0o755)
            authorized = directory / "jump.pub"
            allowed = ",".join(map(str, sources))
            authorized.write_text("".join(f'from="{allowed}" {key}\n' for key in keys), encoding="ascii")
            authorized.chmod(0o644)
            with tempfile.NamedTemporaryFile(mode="w", dir=directory, encoding="ascii") as sample:
                for key in keys:
                    sample.seek(0)
                    sample.truncate()
                    sample.write(key + "\n")
                    sample.flush()
                    runtime.run("ssh-keygen", "-l", "-f", sample.name, capture_output=True)
            opens = " ".join(f"{host}:{number}" for host, number in sorted(endpoints)) or "none"
            config = directory / "sshd_config"
            config.write_text(f"""AddressFamily inet
Port {runtime.SSH_PORT}
HostKey {self.host_key}
AllowUsers jump
PermitRootLogin no
AuthenticationMethods publickey
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
HostbasedAuthentication no
AuthorizedKeysFile {authorized}
StrictModes yes
UseDNS no
LoginGraceTime 20
UnusedConnectionTimeout 2m
MaxSessions 0
PermitTTY no
PermitUserRC no
PermitUserEnvironment no
AllowTcpForwarding local
PermitOpen {opens}
PermitListen none
AllowStreamLocalForwarding no
AllowAgentForwarding no
X11Forwarding no
PermitTunnel no
FingerprintHash sha256
LogLevel DEBUG1
""", encoding="ascii")
            runtime.run(runtime.SSHD, "-t", "-f", str(config), capture_output=True)
            return Policy(sources, keys, endpoints, config)
        except BaseException:
            shutil.rmtree(directory)
            raise

    def _kill_children(self):
        for process in tuple(self.children):
            # The root monitor and its unprivileged session share the dedicated
            # process group. Terminate both before admitting a new policy.
            if process.returncode is None:
                with suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)

    @staticmethod
    def _rules_for(policy):
        if policy is None or not (policy.keys and policy.sources and policy.endpoints):
            return (), ()
        return policy.sources, policy.endpoints

    def activate(self, sources, keys, targets):
        sources = tuple(sorted(set(map(runtime.source_cidr, sources))))
        keys = tuple(sorted(set(map(runtime.public_key, keys))))
        endpoints = frozenset(
            (str(runtime.target_address(target["address"])), runtime.port(target["port"])) for target in targets
        )
        with self.lock:
            if self.closed:
                raise RuntimeError("The SSH listener is closed")
            previous = self.policy
            if previous is not None and (sources, keys, endpoints) == (
                    previous.sources, previous.keys, previous.endpoints):
                return
            if endpoints and runtime.container_interface(targets) != self.interface:
                raise ValueError("The gateway interface changed")
            candidate = self._prepare(sources, keys, endpoints)
            try:
                self._firewall(*self._rules_for(candidate), check=True)
                self._firewall((), ())
                self._kill_children()
                self._firewall(*self._rules_for(candidate))
                self.policy = candidate
            except BaseException:
                shutil.rmtree(candidate.config.parent, ignore_errors=True)
                try:
                    self._firewall(*self._rules_for(previous))
                except BaseException:
                    # Terminate any accepted sockets and leave the installed
                    # deny rules in place if restore cannot be verified.
                    self._close_locked()
                    with suppress(Exception):
                        self._firewall((), ())
                raise
            if previous is not None:
                shutil.rmtree(previous.config.parent, ignore_errors=True)

    def _session(self, connection, peer):
        process = None
        try:
            source, source_port = peer
            addr = ipaddress.IPv4Address(source)
            with connection, self.lock:
                policy = self.policy
                if (self.closed or policy is None or not policy.keys or not policy.endpoints
                        or addr in self.interface.network or not any(addr in net for net in policy.sources)):
                    return
                process = subprocess.Popen(
                    ["capsh", "--shell=/bin/sh", "--drop=cap_net_admin,cap_setpcap", "--",
                     "-c", 'exec "$@"', "sshd", runtime.SSHD, "-i", "-e", "-f", str(policy.config)],
                    stdin=connection, stdout=connection, stderr=subprocess.PIPE,
                    text=True, encoding="utf-8", errors="replace", start_new_session=True,
                )
                self.children.add(process)
            context = None
            authenticated = False
            with process.stderr as messages:
                for message in messages:
                    line = message.rstrip("\r\n")
                    if not authenticated:
                        match = AUTHENTICATED.fullmatch(line)
                        if match and (match[1], int(match[2])) == (source, source_port):
                            authenticated = True
                            # Do not call into persistent storage while holding
                            # the listener lock: a policy edit takes it in the
                            # opposite direction.
                            context = self.usage_context(source, match[3])
                            with self.lock:
                                if self.policy is not policy:
                                    context = None
                    if context is not None:
                        match = CONNECTED.fullmatch(line)
                        if match and (match[1], int(match[2])) in policy.endpoints:
                            self.record_use(context)
        except Exception:
            LOGGER.exception("SSH session or usage accounting failed")
        finally:
            if process is not None:
                with self.lock:
                    if process.returncode is None:
                        with suppress(ProcessLookupError):
                            os.killpg(process.pid, signal.SIGKILL)
                    self.children.discard(process)
                process.wait()
            self.slots.release()

    def serve_forever(self):
        while not self.closed:
            try:
                connection, peer = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                if self.closed:
                    break
                raise
            if not self.slots.acquire(blocking=False):
                connection.close()
                continue
            try:
                threading.Thread(target=self._session, args=(connection, peer), daemon=True).start()
            except BaseException:
                connection.close()
                self.slots.release()
                raise

    def _close_locked(self):
        self.closed = True
        self.listener.close()
        self._kill_children()

    def close(self):
        with self.lock:
            if not self.closed:
                self._close_locked()
                self._firewall((), ())
