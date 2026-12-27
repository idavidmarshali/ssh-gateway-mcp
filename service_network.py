"""Listener and HTTPS authority settings shared by admin and inventory."""

from ipaddress import IPv4Address
import os
import re

from runtime import published_port


HOST = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")


def listener(service, default_port):
    mode = os.environ.get("BEHIND_REVERSE_PROXY", "true").lower()
    if mode not in {"true", "false"}:
        raise ValueError("BEHIND_REVERSE_PROXY must be true or false")
    proxied = mode == "true"
    bind = str(IPv4Address(os.environ.get(f"{service}_BIND_IP", "127.0.0.1")))
    port = published_port(f"{service}_PORT", default_port)
    host = os.environ.get(f"{service}_HOST")
    # Accept the previous MCP hostname variable during upgrades.
    if not host and service == "MCP":
        host = os.environ.get("MCP_PROXY_HOST")
    host = host or bind
    if not HOST.fullmatch(host) or host == "0.0.0.0":
        raise ValueError(f"Set {service}_HOST to the hostname or IPv4 used by clients")
    authority = host if proxied or port == 443 else f"{host}:{port}"
    tls = {}
    if not proxied:
        tls = {"ssl_certfile": os.environ.get(f"{service}_TLS_CERT"),
               "ssl_keyfile": os.environ.get(f"{service}_TLS_KEY")}
        if not all(tls.values()):
            raise ValueError(f"Set {service}_TLS_CERT and {service}_TLS_KEY for direct HTTPS")
    return bind, port, authority, proxied, tls


def proxy_ip():
    address = IPv4Address(os.environ.get("TRUSTED_PROXY_IP", "127.0.0.1"))
    if address.is_unspecified or address.is_multicast or address.is_reserved:
        raise ValueError("TRUSTED_PROXY_IP must identify one IPv4 peer")
    return str(address)
