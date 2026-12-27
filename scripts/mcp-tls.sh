#!/bin/sh
set -eu
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for path in mcp/tls proxy/client; do
    if [ -e "$path" ]; then
        printf 'Already exists: %s\n' "$path" >&2
        exit 1
    fi
done

openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -sha256 -subj '/CN=SSH Gateway MCP CA' \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -keyout "$work/ca.key" -out "$work/ca.crt"
for name in server client; do
    openssl req -new -newkey rsa:2048 -nodes -subj "/CN=ssh-gateway-mcp-$name.internal" \
      -keyout "$work/$name.key" -out "$work/$name.csr"
    if [ "$name" = server ]; then
        printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:ssh-gateway-mcp-server.internal\n' > "$work/extensions"
    else
        printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' > "$work/extensions"
    fi
    openssl x509 -req -in "$work/$name.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" \
      -days 365 -sha256 -extfile "$work/extensions" -out "$work/$name.crt"
done
install -d -m 0700 mcp/tls proxy/client
install -m 0444 "$work/ca.crt" "$work/server.crt" mcp/tls/
install -m 0440 -g 20001 "$work/server.key" mcp/tls/
install -m 0600 "$work/ca.crt" "$work/client.crt" "$work/client.key" proxy/client/
