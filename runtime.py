import fcntl
import ipaddress as ip
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess as sp
import sys
import tempfile

import yaml


PRIVATE = tuple(map(ip.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
CONFIG = Path("/config/config.yaml")
WORK = Path("/run/gateway")
STATE = Path("/state")
TLS = Path("/run/mcp")
SSH_PORT, MCP_PORT = 2222, 8443
MCP_UID = 20001
SSHD = "/usr/sbin/sshd"
KEY_TYPE = re.compile(r"(?:ssh-(?:ed25519|rsa)|ecdsa-sha2-nistp(?:256|384|521)|sk-(?:ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)")


class ConfigLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if getattr(self.peek_event(), "anchor", None) is not None:
            raise ValueError("YAML anchors and aliases are unsupported")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        if not isinstance(node, yaml.MappingNode):
            raise ValueError("Expected a mapping")
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise ValueError("Config mapping keys must be unique strings")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def decimal_integer(loader, node):
    raw = loader.construct_scalar(node)
    if not re.fullmatch(r"0|[1-9][0-9]*", raw):
        raise ValueError("Use plain decimal integers in YAML config")
    return int(raw)


ConfigLoader.add_constructor("tag:yaml.org,2002:int", decimal_integer)


def run(*args, **kwargs):
    return sp.run(args, check=True, text=True, **kwargs)


def check_fields(value, fields, label):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise ValueError(f"{label} requires exactly: {', '.join(fields)}")


def check_list(value, label, maximum):
    if not isinstance(value, list) or not 1 <= len(value) <= maximum:
        raise ValueError(f"{label} requires 1–{maximum} entries")
    return value


def private_address(value):
    if not isinstance(value, str):
        raise ValueError("Expected a private IPv4 address")
    address = ip.IPv4Address(value)
    if value != str(address) or not any(address in network for network in PRIVATE):
        raise ValueError("Expected a private IPv4 address")
    return address


def target_address(value):
    if not isinstance(value, str):
        raise ValueError("Expected a unicast IPv4 address for the target")
    address = ip.IPv4Address(value)
    if (value != str(address) or address.packed[0] == 0 or address.is_loopback
            or address.is_link_local or address.is_multicast or address.is_reserved):
        raise ValueError("Expected a unicast IPv4 address for the target")
    return address


def global_address(address):
    return address.is_global and not address.is_multicast and not address.is_reserved


def public_address(value):
    if not value:
        return None
    address = ip.IPv4Address(value)
    if value != str(address) or not global_address(address):
        raise ValueError("GATEWAY_PUBLIC_IP must be a globally routable unicast IPv4 address")
    return address


def port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise ValueError("Expected a port from 1 to 65535")
    return value


def published_port(name, default):
    value = os.environ.get(name, str(default))
    if not re.fullmatch(r"[1-9][0-9]{0,4}", value):
        raise ValueError(f"{name} must be a decimal port")
    return port(int(value))


def source_cidr(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9.]+/[0-9]{1,2}", value):
        raise ValueError("SSH sources require explicit IPv4 CIDRs")
    network = ip.IPv4Network(value)
    if not network.prefixlen:
        raise ValueError("A default source route is not allowed")
    return network


def public_key(value):
    if not isinstance(value, str) or not value.isascii() or any(c in value for c in ("\r", "\n", "\x00")):
        raise ValueError("Expected a plain OpenSSH public key")
    parts = value.split()
    if len(parts) < 2 or not KEY_TYPE.fullmatch(parts[0]) or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", parts[1]):
        raise ValueError("Expected a plain OpenSSH public key")
    return " ".join(parts[:2])


def read_config():
    with CONFIG.open("rb") as source:
        data = source.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        raise ValueError("Config exceeds 1 MiB")
    config = yaml.load(data, Loader=ConfigLoader)
    check_fields(config, ("ssh", "targets"), "Config")
    ssh = config["ssh"]
    check_fields(ssh, ("allowed_sources", "public_keys"), "ssh")
    sources = list(dict.fromkeys(
        source_cidr(value) for value in check_list(ssh["allowed_sources"], "ssh.allowed_sources", 100)
    ))
    if any(not net.prefixlen for net in ip.collapse_addresses(sources)):
        raise ValueError("Combined SSH sources must not cover all IPv4")
    keys = list(dict.fromkeys(public_key(value) for value in check_list(ssh["public_keys"], "ssh.public_keys", 100)))
    targets, aliases = [], set()
    for row in check_list(config["targets"], "targets", 250):
        check_fields(row, ("alias", "address", "port", "user"), "Target")
        alias, user = row["alias"], row["user"]
        if not isinstance(alias, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", alias) or alias in aliases:
            raise ValueError("Expected a unique lowercase target alias")
        if not isinstance(user, str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}\$?", user):
            raise ValueError("Expected a safe destination username")
        aliases.add(alias)
        targets.append({"alias": alias, "address": str(target_address(row["address"])),
                        "port": port(row["port"]), "user": user})
    return sources, keys, targets


def container_interface(targets):
    data = json.loads(run("ip", "-j", "-4", "addr", "show", "dev", "eth0", capture_output=True).stdout)
    addresses = [row for item in data for row in item["addr_info"] if row["scope"] == "global"]
    if len(addresses) != 1:
        raise ValueError("Gateway needs one IPv4 Docker bridge interface")
    single = addresses[0]
    interface = ip.IPv4Interface(f'{single["local"]}/{single["prefixlen"]}')
    for address in dict.fromkeys(target["address"] for target in targets):
        routes = json.loads(run("ip", "-j", "-4", "route", "get", address, capture_output=True).stdout)
        if (len(routes) != 1 or routes[0].get("type", "unicast") != "unicast"
                or routes[0].get("dev") != "eth0" or not routes[0].get("gateway")):
            raise ValueError("Each target must route via the Docker bridge gateway")
    return interface


def validate_private_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("Invalid persisted private key permissions")


def state_directory(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError("Gateway state must be a root-owned directory")


def generate_tls(source, hosts):
    san = ",".join(f"IP:{host}" for host in hosts)
    if len(hosts) == 1:
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365", "-sha256",
            "-subj", f"/CN={hosts[0]}", "-addext", f"subjectAltName={san}",
            "-keyout", "server.key", "-out", "server.crt", cwd=source,
            stdout=sp.DEVNULL, stderr=sp.DEVNULL)
        return
    quiet = {"cwd": source, "stdout": sp.DEVNULL, "stderr": sp.DEVNULL}
    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-sha256",
        "-subj", "/CN=SSH Gateway MCP CA", "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.crt", **quiet)
    run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
        "-subj", f"/CN={hosts[0]}", "-keyout", "server.key", "-out", "server.csr", **quiet)
    extensions = source / "server.ext"
    extensions.write_text(f"""basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName={san}
""", encoding="ascii")
    run("openssl", "x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
        "-days", "825", "-sha256", "-extfile", "server.ext", "-out", "server.crt", **quiet)
    (source / "server.csr").unlink()
    extensions.unlink()


def prepare_tls(hosts):
    master = STATE / "mcp"
    state_directory(master)
    folder = master / ("tls-" + "-".join(map(str, hosts)))
    if not os.path.lexists(folder):
        with tempfile.TemporaryDirectory(dir=master) as tmp:
            source = Path(tmp)
            generate_tls(source, hosts)
            source.rename(folder)
    state_directory(folder)
    validate_private_file(folder / "server.key")
    for host in hosts:
        check = run("openssl", "x509", "-in", str(folder / "server.crt"), "-noout", "-checkip", str(host),
                    capture_output=True)
        if check.stdout.strip() != f"IP {host} does match certificate":
            raise ValueError("Persisted MCP certificate does not match its configured IPv4 addresses")
    ca = folder / ("ca.crt" if len(hosts) > 1 else "server.crt")
    if len(hosts) > 1:
        run("openssl", "verify", "-purpose", "sslserver", "-CAfile", str(ca), str(folder / "server.crt"),
            stdout=sp.DEVNULL)
    TLS.mkdir(mode=0o700)
    for filename in ("server.key", "server.crt"):
        dest = TLS / filename
        shutil.copyfile(folder / filename, dest)
        if filename == "server.key":
            os.chown(dest, 0, MCP_UID)
            dest.chmod(0o440)
        else:
            dest.chmod(0o444)
    ca_path = TLS / "ca.crt"
    shutil.copyfile(ca, ca_path)
    ca_path.chmod(0o444)
    os.chown(TLS, 0, MCP_UID)
    TLS.chmod(0o750)


def prepare_sshd(sources, keys, endpoints, interface):
    host_key = STATE / "ssh_host_ed25519"
    if not os.path.lexists(host_key):
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(host_key))
    validate_private_file(host_key)
    # Absolute AuthorizedKeysFile is intentionally readable by the jump user.
    # StrictModes still requires that only root can write it.
    authorized = WORK / "jump.pub"
    allowed = ",".join(map(str, sources))
    authorized.write_text("".join(f'from="{allowed}" {key}\n' for key in keys), encoding="ascii")
    authorized.chmod(0o644)
    # Validate each key alone so a valid entry cannot mask malformed ones.
    with tempfile.NamedTemporaryFile(mode="w", dir=WORK, encoding="ascii") as scratch:
        for key in keys:
            scratch.seek(0)
            scratch.truncate()
            scratch.write(key + "\n")
            scratch.flush()
            run("ssh-keygen", "-l", "-f", scratch.name, stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    opens = " ".join(f"{host}:{number}" for host, number in endpoints)
    config = WORK / "sshd_config"
    config.write_text(f"""AddressFamily inet
ListenAddress {interface.ip}:{SSH_PORT}
Port {SSH_PORT}
HostKey {host_key}
PidFile /run/sshd.pid
AllowUsers jump
PermitRootLogin no
AuthenticationMethods publickey
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
HostbasedAuthentication no
AuthorizedKeysFile {authorized}
StrictModes yes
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
LogLevel VERBOSE
""", encoding="ascii")
    Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
    run(SSHD, "-t", "-f", str(config))
    return config


def nft_set(networks):
    return "{ " + ", ".join(map(str, networks)) + " }"


def mcp_sources(sources, allow_public):
    approved = [
        private if private.subnet_of(source) else source
        for source in sources for private in PRIVATE if source.overlaps(private)
    ]
    if allow_public:
        approved.extend(source for source in sources
                        if source.prefixlen == 32 and global_address(source.network_address))
    return list(ip.collapse_addresses(approved))


def firewall(interface, sources, endpoints, allow_public=False, *, ssh_only=False):
    ingress, egress = [], []
    listeners = [(SSH_PORT, sources)]
    if not ssh_only:
        listeners.append((MCP_PORT, mcp_sources(sources, allow_public)))
    for listen_port, approved in listeners:
        if not approved:
            continue
        ingress.append(f'iifname "eth0" ip saddr {interface.network} tcp dport {listen_port} drop')
        ingress.append(
            f'iifname "eth0" ip saddr {nft_set(approved)} ip daddr {interface.ip} '
            f'tcp dport {listen_port} ct state {{ new, established }} accept'
        )
        egress.append(
            f'oifname "eth0" ip daddr {nft_set(approved)} ip saddr {interface.ip} '
            f'tcp sport {listen_port} ct state established ct direction reply accept'
        )
    for address, number in endpoints:
        ingress.append(f'iifname "eth0" ip saddr {address} tcp sport {number} ct state established ct direction reply accept')
        egress.append(f'oifname "eth0" ip daddr {address} tcp dport {number} ct state {{ new, established }} ct direction original accept')
    return "\n".join([
        "add table inet ssh_gateway", "delete table inet ssh_gateway", "table inet ssh_gateway {",
        "chain ingress { type filter hook input priority filter; policy drop;", *ingress, "}",
        "chain egress { type filter hook output priority filter; policy drop;", *egress, "}",
        "chain transit { type filter hook forward priority filter; policy drop; }", "}", "",
    ])


def supervise(config, *, ssh_only=False):
    processes = []

    def stop(_signal, _frame):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        processes.append(sp.Popen(["capsh", "--shell=/bin/sh", "--drop=cap_net_admin,cap_setpcap", "--",
                                   "-c", 'exec "$@"', "sshd", SSHD, "-D", "-e", "-f", str(config)]))
        if not ssh_only:
            processes.append(sp.Popen(["capsh", "--shell=/bin/sh", "--drop=all", f"--gid={MCP_UID}",
                                       f"--uid={MCP_UID}", "--", "-c", "exec python3 /app/mcp_service.py"]))
        print("SSH gateway ready.", flush=True)
        failed_pid, _ = os.wait()
        for process in processes:
            if process.pid == failed_pid:
                process.returncode = 1
        raise ValueError("A gateway listener exited")
    finally:
        for process in processes:
            if process.poll() is None:
                process.terminate()
        for process in processes:
            try:
                process.wait(timeout=5)
            except sp.TimeoutExpired:
                process.kill()
                process.wait()


def main():
    ssh_only = os.environ.get("SSH_ONLY") == "1"
    host_ip = private_address(os.environ.get("GATEWAY_BIND_IP"))
    public_ip = public_address(os.environ.get("GATEWAY_PUBLIC_IP"))
    mcp_hosts = [host_ip] if public_ip is None else [host_ip, public_ip]
    ssh_port = published_port("SSH_PORT", SSH_PORT)
    mcp_port = published_port("MCP_PORT", MCP_PORT)
    if not ssh_only and ssh_port == mcp_port:
        raise ValueError("Published SSH and MCP ports must differ")
    sources, keys, targets = read_config()
    interface = container_interface(targets)
    endpoints = list(dict.fromkeys((item["address"], item["port"]) for item in targets))
    state_directory(STATE)
    with (STATE / ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        WORK.mkdir(mode=0o755)
        WORK.chmod(0o755)
        (WORK / "inventory.json").write_text(json.dumps({
            "targets": targets,
            "gateway": {"host": str(host_ip), "port": ssh_port, "user": "jump"},
            "mcp_hosts": list(map(str, mcp_hosts)),
        }), encoding="utf-8")
        (WORK / "inventory.json").chmod(0o644)
        config = prepare_sshd(sources, keys, endpoints, interface)
        if not ssh_only:
            prepare_tls(mcp_hosts)
        run("nft", "-f", "-", input=firewall(interface, sources, endpoints, public_ip is not None, ssh_only=ssh_only))
        supervise(config, ssh_only=ssh_only)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except yaml.YAMLError:
        sys.exit("Startup refused: invalid or unsupported YAML")
    except (OSError, ValueError, RecursionError, sp.CalledProcessError) as error:
        sys.exit(f"Startup refused: {error}")
