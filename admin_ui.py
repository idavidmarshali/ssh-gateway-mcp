"""Loopback HTTP administration behind an HTTPS reverse proxy."""
import argparse
from datetime import datetime, timezone
from getpass import getpass
import hashlib
import hmac
from html import escape
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
from service_network import listener, proxy_ip
import socket
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit

USERNAME = re.compile(r"[A-Za-z0-9_.-]{1,63}")
MAX_FORM = 32 * 1024
MAX_RPC = 1024 * 1024
SESSION = "__Host-gateway-admin"
LOGIN = "__Host-gateway-login"
SESSION_AGE = 8 * 60 * 60
LOGIN_AGE = 10 * 60
WEEK = 7 * 86400
MCP_PAGE = 'mcp-server'
PAGES = {"servers": "Servers", "keys": "SSH Keys", "ips": "Allowed IPs", MCP_PAGE: "MCP"}
STATES = {"active": "Active", "expired": "Expired", "revoked": "Revoked"}
ICON = {
    "servers": '<rect x="3" y="3" width="18" height="8" rx="2"/><rect x="3" y="13" width="18" height="8" rx="2"/><path d="M7 7h.01M7 17h.01"/>',
    "keys": '<circle cx="8" cy="15" r="5"/><path d="m12 11 8-8 2 2-2 2 2 2-2 2-2-2-4 4"/>',
    "ips": '<rect x="9" y="2" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="16" y="16" width="6" height="6" rx="1"/><path d="M12 8v4M5 16v-4h14v4"/>',
    MCP_PAGE: '<path d="M10 13a5 5 0 0 0 7.5.5l4-4a5 5 0 0 0-7-7L12 5M14 11a5 5 0 0 0-7.5-.5l-4 4a5 5 0 0 0 7 7L12 19"/>',
    "shield": '<path d="M12 22c4-2 8-5.5 8-11V5l-8-3-8 3v6c0 5.5 4 9 8 11Z"/><path d="m9 12 2 2 4-4"/>',
}
CSS = """
:root{font:15px/1.5 system-ui,sans-serif;color:#14233b;background:#f4f6fb;--blue:#245ad6;--muted:#5e6d82;--line:#e3e9f2}*{box-sizing:border-box}body{margin:0}button,input,textarea{font:inherit}button{cursor:pointer}a{color:#245ad6}button:focus-visible,a:focus-visible,input:focus-visible,textarea:focus-visible{outline:3px solid #6c98ff;outline-offset:3px}.layout{display:grid;grid-template-columns:224px minmax(0,1fr);min-height:100vh}aside{background:#102039;color:#b9c9e2;padding:27px 16px}.brand{display:flex;align-items:center;gap:12px;padding:0 6px;margin-bottom:32px;color:#fff;font-size:17px;font-weight:700;letter-spacing:-.3px}.brand i{background:#2c62db;border-radius:10px;padding:9px;display:flex}.brand small{display:block;color:#aabedb;font-size:12px;font-weight:500;letter-spacing:0}svg{width:19px;height:19px;fill:none;stroke:currentColor;stroke-width:1.75;stroke-linecap:round;stroke-linejoin:round;flex:none;vertical-align:middle}
nav{display:grid;gap:5px}nav a{color:inherit;text-decoration:none;border-radius:8px;padding:11px 12px;display:flex;gap:10px;align-items:center;white-space:nowrap}nav a:hover{background:#203652;color:white}nav a[aria-current=page]{background:#244882;color:#fff;font-weight:650}header{min-height:65px;background:#fff;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:8px 30px;gap:12px}main{padding:34px 30px;max-width:1220px;margin:auto}.title{margin-bottom:22px}.title p{margin:5px 0 0}.title h1{font-size:30px;letter-spacing:-.8px;margin:0;line-height:1.2}.muted{color:var(--muted)}
.notice{background:#eaf1ff;border:1px solid #d5e3fd;border-radius:10px;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 16px;margin-bottom:22px}.notice strong{display:block}.action{border:1px solid #cdd7e6;background:white;padding:8px 13px;border-radius:7px;color:#243757;white-space:nowrap;font-weight:600}.action:hover{border-color:var(--blue)}.primary{background:var(--blue);color:white;border-color:var(--blue)}.primary:hover{background:#1b49b4}.danger{border:0;background:none;color:#b32839;padding:3px 0}.card{background:white;border:1px solid var(--line);border-radius:11px;overflow:hidden;margin-bottom:20px}.scroll{overflow:auto}table{width:100%;border-collapse:collapse;min-width:540px;text-align:left}th,td{padding:14px 17px;border-bottom:1px solid #eaf0f6}th{font-size:13px;font-weight:650;background:#f8fafd;color:#465874;white-space:nowrap}tbody tr:last-child td{border-bottom:0}td small{display:block;color:var(--muted)}code{font:13px ui-monospace,monospace;overflow-wrap:anywhere}.pill{display:inline-block;padding:3px 8px;border-radius:999px;background:#e8f6ee;color:#176344;font-size:12px;white-space:nowrap}.pill.warn{background:#fff0d9;color:#774710}.pill.off{background:#edf0f5;color:#4e5867}.foot{padding:14px 17px;border-top:1px solid var(--line);font-size:13px;color:var(--muted)}.tabs{display:flex;gap:23px;border-bottom:1px solid var(--line);padding:0 17px}.tabs a{text-decoration:none;border-bottom:2px solid transparent;padding:14px 1px 12px;color:var(--muted)}.tabs a[aria-current=page]{border-color:var(--blue);color:var(--blue);font-weight:650}
details.editor{background:#fff;border:1px solid var(--line);padding:12px 16px;border-radius:9px;margin:0 0 19px}summary{cursor:pointer;font-weight:650}.fields{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin:12px 0}form{margin:0}label{display:block;font-weight:600}input:not([type=hidden]),textarea{width:100%;margin-top:5px;border:1px solid #cdd7e6;border-radius:7px;padding:8px;background:#fff;color:inherit}textarea{font:13px ui-monospace,monospace;resize:vertical}.login{max-width:460px;margin:8vh auto;padding:24px}.login label{margin:14px 0}.actions{display:flex;gap:12px;align-items:center}.error{color:#a12936}.login h1{margin-top:0}.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
@media(max-width:740px){.layout{grid-template-columns:1fr}aside{padding:14px 12px}.brand{margin-bottom:10px}nav{display:flex;overflow:auto}header{min-height:54px;padding:7px 14px}main{padding:24px 12px}.title h1{font-size:25px}.notice{flex-wrap:wrap}}
"""


FAVICON = Path(__file__).with_name("assets") / "favicon.png"


def icon(name):
    return f'<svg viewBox="0 0 24 24" aria-hidden="true">{ICON[name]}</svg>'


def page(title, content, *, active=None, csrf=None):
    if active:
        links = []
        for route, label in PAGES.items():
            selected = ' aria-current="page"' if route == active else ''
            links.append(f'<a href="/{route}"{selected}>{icon(route)}{label}</a>')
        nav = ''.join(links)
        logout = post_form('/logout', csrf, '<button class="action">Sign out</button>')
        content = (f'<div class="layout"><aside><div class="brand"><i>{icon("shield")}</i><div>SSH Gateway'
                   f'<small>Administration</small></div></div><nav aria-label="Gateway administration">{nav}'
                   f'</nav></aside><div><header><strong>{escape(title)}</strong>{logout}</header>'
                   f'<main>{content}</main></div></div>')
    else:
        content = f'<main>{content}</main>'
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{escape(title)} · SSH Gateway</title>'
            f'<link rel="icon" type="image/png" href="/favicon.png"><style>{CSS}</style></head><body>{content}</body></html>')


def hidden(name, value):
    return f'<input type="hidden" name="{escape(name)}" value="{escape(str(value), quote=True)}">'


def field(name, label, value='', extra=''):
    return (f'<label>{escape(label)}<input name="{escape(name)}" '
            f'value="{escape(str(value), quote=True)}" {extra}></label>')


def post_form(route, csrf, body, **fields):
    values = ''.join(hidden(key, value) for key, value in fields.items())
    return f'<form method="post" action="{escape(route)}">{hidden("csrf", csrf)}{values}{body}</form>'


def login_page(csrf=None, error='', *, locked=False):
    if locked:
        body = '<p>Sign-in is locked. Reset it from the gateway server console.</p>'
    else:
        fields = field('username', 'Username', extra='required maxlength="63" autocomplete="username"')
        fields += field('password', 'Password', extra='type="password" required maxlength="256" autocomplete="current-password"')
        body = post_form('/login', csrf, fields + '<button class="action primary">Sign in</button>')
    notice = f'<p class="error" role="alert">{escape(error)}</p>' if error else ''
    return page('Sign in', f'<section class="card login"><h1>Gateway administration</h1>{notice}{body}</section>')


def password_hash(password, salt):
    return hashlib.scrypt(password.encode('utf-8'), salt=salt, n=32768, r=8, p=1, maxmem=67108864)


def credentials(path):
    record = json.loads(path.read_text(encoding='utf-8'))
    user, salt, digest = record['username'], record['salt'], record['hash']
    if not USERNAME.fullmatch(user) or not re.fullmatch(r'[a-f0-9]{32}', salt) or not re.fullmatch(r'[a-f0-9]{128}', digest):
        raise ValueError('Invalid administrator credential file')
    return user, bytes.fromhex(salt), bytes.fromhex(digest)


def signature(key, purpose, value):
    return hmac.digest(key, f'{purpose}:{value}'.encode(), 'sha256').hex()


def issue(key, purpose, age):
    value = f'{int(time.time()) + age}.{secrets.token_hex(24)}'
    return f'{value}.{signature(key, purpose, value)}'


def valid(key, purpose, cookie):
    if not re.fullmatch(r'[0-9]{1,12}\.[a-f0-9]{48}\.[a-f0-9]{64}', cookie):
        return False
    value, digest = cookie.rsplit('.', 1)
    return int(value.split('.')[0]) >= time.time() and hmac.compare_digest(digest, signature(key, purpose, value))


def client_address(headers):
    values = headers.get_all('X-Forwarded-For')
    if not values or len(values) != 1:
        raise ValueError('Expected one verified client IP')
    try:
        return ipaddress.IPv4Address(values[0])
    except ValueError as err:
        raise ValueError('Expected one verified IPv4 client IP') from err

class PolicyError(ValueError):
    """The policy controller rejected a request."""


def rpc(path, action, payload):
    data = (json.dumps({'action': action, 'payload': payload}) + '\n').encode()
    if len(data) > MAX_RPC:
        raise PolicyError('Policy request is too large')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(25)
        conn.connect(path)
        conn.sendall(data)
        with conn.makefile('rb') as stream:
            reply = stream.readline(MAX_RPC + 1)
    if not reply.endswith(b'\n') or len(reply) > MAX_RPC:
        raise OSError('Incomplete controller response')
    document = json.loads(reply)
    if document.get('ok') is not True:
        raise PolicyError(str(document.get('error', 'Policy update failed')))
    if not isinstance(document.get('result'), dict):
        raise OSError('Invalid controller response')
    return document['result']


def compact_time(moment):
    return 'Never' if moment is None else time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(moment))


def expiry(row):
    end = (row['last_used_at'] if row['last_used_at'] is not None else row['created_at']) + WEEK
    if row['state'] != 'active':
        return compact_time(row.get('ended_at'))
    seconds = max(0, end - time.time())
    hours = int((seconds + 3599) // 3600)
    if hours <= 24:
        return f'In {hours} h' if hours else 'Due now'
    return f'In {(hours + 23) // 24} days'


def table(columns, rows, note=''):
    header = ''.join(f'<th scope="col">{escape(title)}</th>' if title else '<th scope="col"><span class="sr">Actions</span></th>' for title in columns)
    empty = f'<tr><td class="muted" colspan="{len(columns)}">No entries in this view.</td></tr>'
    body = ''.join('<tr>' + ''.join(f'<td>{cell}</td>' for cell in row) + '</tr>' for row in rows) or empty
    foot = f'<div class="foot">{escape(note)}</div>' if note else ''
    return f'<section class="card"><div class="scroll"><table><thead><tr>{header}</tr></thead><tbody>{body}</tbody></table></div>{foot}</section>'


def editor(label, content):
    return f'<details class="editor"><summary>{escape(label)}</summary>{content}</details>'


def button(label, kind='primary'):
    return f'<button class="action {kind}">{escape(label)}</button>'


def mutate_form(csrf, revision, action, page_name, content, **fields):
    return post_form('/policy', csrf, content, revision=revision, action=action, page=page_name, **fields)


def target_form(csrf, revision, target=None):
    row = target or {}
    fields = [field('alias', 'Alias', row.get('alias', ''), 'required maxlength="63"'),
              field('address', 'IPv4 address', row.get('address', ''), 'required maxlength="15"'),
              field('port', 'SSH port', row.get('port', 22), 'type="number" min="1" max="65535" required'),
              field('user', 'Username', row.get('user', ''), 'required maxlength="32"')]
    body = '<div class="fields">' + ''.join(fields) + '</div>' + button('Save server')
    previous = {'original_alias': row['alias']} if 'alias' in row else {}
    return mutate_form(csrf, revision, 'save_target', 'servers', body, **previous)


def render_access(state, tab, csrf, active, address):
    rows = []
    revision = state['revision']
    is_ip = tab == 'ips'
    entries = state['sources' if is_ip else 'keys']
    paths = []
    for key, label in STATES.items():
        current = ' aria-current="page"' if key == active else ''
        paths.append(f'<a href="/{tab}?state={key}"{current}>{label}</a>')
    tabs = '<div class="tabs" aria-label="Filter by status">' + ''.join(paths) + '</div>'
    for row in entries:
        if row['state'] != active:
            continue
        if is_ip:
            name = f'<code>{escape(row["cidr"])}</code>'
            payload = {'cidr': row['cidr']}
        else:
            key_parts = row['public_key'].split(None, 2)
            label = key_parts[2] if len(key_parts) > 2 else key_parts[0]
            name = f'<strong>{escape(label)}</strong><small><code>{escape(row["fingerprint"])}</code></small>'
            payload = {'public_key': row['public_key']}
        if active == 'active':
            action = 'remove_source' if is_ip else 'remove_key'
            confirm = mutate_form(csrf, revision, action, tab, button('Confirm removal', 'danger'), id=row['id'])
            change = '<details><summary>Revoke</summary>' + confirm + '</details>'
        else:
            action = 'add_source' if is_ip else 'add_key'
            change = mutate_form(csrf, revision, action, tab, button('Add again', ''), **payload)
        remaining = expiry(row)
        style = '' if active == 'active' else ' off'
        status = f'<span class="pill{style}">{STATES[active]}</span>'
        rows.append((name, escape(compact_time(row['last_used_at'])), escape(remaining), status, change))
    title = 'Add IP' if is_ip else 'Add SSH key'
    if is_ip:
        example = field('cidr', 'IP address or CIDR', extra='required maxlength="18" placeholder="203.0.113.42/32"')
        action = 'add_source'
    else:
        example = '<label>OpenSSH public key<textarea name="public_key" required rows="3" maxlength="16384"></textarea></label>'
        action = 'add_key'
    new = editor(title, mutate_form(csrf, revision, action, tab, '<div class="fields">' + example + '</div>' + button(title)))
    notice = ''
    if is_ip and not any(row['state'] == 'active' and address in ipaddress.ip_network(row['cidr']) for row in entries):
        self_add = mutate_form(csrf, revision, 'add_my_ip', tab, button('Add my IP', ''))
        notice = (f'<div class="notice"><div><strong>Your IP isn’t on the allowlist</strong>'
                  f'<code>{escape(str(address))}</code></div>{self_add}</div>')
    return notice + new + tabs + table(
        ('Address / CIDR' if is_ip else 'Key', 'Last used (UTC)', 'Expires' if active == 'active' else 'Ended (UTC)', 'Status', ''),
        rows, 'Unused entries expire after 7 days. Add an expired or revoked entry again to restore access.')


def token_expiration(value):
    if not value:
        return None
    expiration = datetime.strptime(value, '%Y-%m-%dT%H:%M').replace(tzinfo=timezone.utc)
    if expiration.strftime('%Y-%m-%dT%H:%M') != value or expiration.timestamp() <= time.time():
        raise ValueError('Enter an expiry in the future')
    return int(expiration.timestamp())


def render_mcp_tokens(state, csrf):
    revision = state['revision']
    label = field('label', 'Name', extra='required maxlength="63" autocomplete="off"')
    expiration = field('expires', 'Expires (UTC, optional)', extra='type="datetime-local"')
    create = ('<div class="fields">' + label + expiration + '</div>'
              '<p class="muted">Leave the expiry blank for a token that lasts until revoked.</p>'
              + button('Create token'))
    rows = []
    now = time.time()
    for token in state.get('mcp_tokens', []):
        expires_at = token['expires_at']
        if token['revoked_at'] is not None:
            status = 'revoked'
        elif expires_at is not None and expires_at <= now:
            status = 'expired'
        else:
            status = 'active'
        action = ''
        if status == 'active':
            form = mutate_form(csrf, revision, 'revoke_mcp_token', MCP_PAGE, button('Confirm revocation', 'danger'),
                               id=token['id'])
            action = '<details><summary>Revoke</summary>' + form + '</details>'
        pill = 'pill' if status == 'active' else 'pill off'
        rows.append((escape(token['label']), compact_time(token['created_at']), compact_time(expires_at),
                     f'<span class="{pill}">{STATES[status]}</span>', action))
    return ('<h2>Authorization tokens</h2>'
            + editor('Create token', mutate_form(csrf, revision, 'create_mcp_token', MCP_PAGE, create))
            + table(('Name', 'Created', 'Expires', 'Status', ''), rows))


def created_mcp_token(token, csrf):
    content = ('<div class="title"><h1>MCP token created</h1>'
               '<p class="muted">Copy this token now. It is shown only once.</p></div>'
               '<div class="card foot"><label>Bearer token'
               f'<textarea readonly rows="2" spellcheck="false">{escape(token)}</textarea></label>'
               f'<p><a href="/{MCP_PAGE}">Back to MCP</a></p></div>')
    return page('MCP token created', content, active=MCP_PAGE, csrf=csrf)


def dashboard(state, tab, csrf, active, address):
    revision = state['revision']
    title = PAGES[tab]
    if tab in ('ips', 'keys'):
        lead = 'Manage access to the SSH jump.'
        body = render_access(state, tab, csrf, active, address)
    else:
        rows = []
        for target in state['targets']:
            address_text = f'<code>{escape(target["address"])}</code>'
            row = (escape(target['alias']), address_text, str(int(target['port'])), escape(target['user']))
            if tab == 'servers':
                remove = mutate_form(csrf, revision, 'remove_target', tab, button('Confirm removal', 'danger'), alias=target['alias'])
                row += ('<details><summary>Edit</summary>' + target_form(csrf, revision, target) +
                        '</details><details><summary>Remove</summary>' + remove + '</details>',)
            rows.append(row)
        columns = ('Server', 'Address', 'SSH port', 'Username')
        if tab == 'servers':
            lead = 'Manage the exact addresses and ports the gateway can forward to.'
            body = editor('Add server', target_form(csrf, revision)) + table((*columns, ''), rows)
        else:
            lead = 'Manage bearer tokens and review the inventory available to MCP clients.'
            body = (render_mcp_tokens(state, csrf) + '<h2>Destination inventory</h2>'
                    + table(columns, rows, 'A valid MCP bearer token can read every configured destination. SSH uses its own credentials.'))
    heading = f'<div class="title"><h1>{title}</h1><p class="muted">{lead}</p></div>'
    return page(title, heading + body, active=tab, csrf=csrf)

class AdminServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 12

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ssl.SSLError, ConnectionError)):
            super().handle_error(request, client_address)

    def get_request(self):
        request, address = super().get_request()
        request.settimeout(8)
        if getattr(self, 'tls', None):
            request = self.tls.wrap_socket(request, server_side=True, do_handshake_on_connect=False)
        return request, address

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


class Handler(BaseHTTPRequestHandler):
    server_version = 'SSH-Gateway'
    sys_version = ''

    def log_message(self, *_args):
        return

    def reply(self, status, content='', *, location=None, cookies=(), content_type='text/html; charset=utf-8'):
        body = content.encode() if isinstance(content, str) else content
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        # A same-origin form must retain its Origin for the POST check.
        self.send_header('Referrer-Policy', 'same-origin')
        self.send_header('Content-Security-Policy', "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        if location:
            self.send_header('Location', location)
        for name, value, age in cookies:
            self.send_header('Set-Cookie', f'{name}={value}; Max-Age={age}; Path=/; Secure; HttpOnly; SameSite=Strict')
        self.end_headers()
        if body:
            self.wfile.write(body)

    def problem(self, status, message):
        self.reply(status, page('Administration', f'<p class="error" role="alert">{escape(message)}</p><a href="/">Return to administration</a>'))

    def cookie(self, name):
        parsed = SimpleCookie()
        values = self.headers.get_all('Cookie') or []
        if len(values) != 1:
            return ''
        try:
            parsed.load(values[0])
        except CookieError:
            return ''
        return parsed[name].value if name in parsed else ''

    def trusted_client(self):
        if self.headers.get_all('Host') != [self.server.authority]:
            raise PermissionError
        if not getattr(self.server, 'behind_proxy', True):
            return self.client_address[0]
        if (self.client_address[0] != getattr(self.server, 'proxy_peer', '127.0.0.1')
                or self.headers.get_all('X-Forwarded-Proto') != ['https']):
            raise PermissionError
        try:
            return client_address(self.headers)
        except ValueError as exc:
            raise PermissionError from exc

    def call(self, action, payload):
        return rpc(self.server.control, action, payload)

    def form(self):
        if self.headers.get_content_type() != 'application/x-www-form-urlencoded' or self.headers.get('Transfer-Encoding'):
            raise ValueError('Expected a URL-encoded form')
        lengths = self.headers.get_all('Content-Length') or []
        if len(lengths) != 1 or not lengths[0].isdigit():
            raise ValueError('Invalid form length')
        length = int(lengths[0])
        if not 0 < length <= MAX_FORM:
            raise ValueError('Invalid form length')
        fields = parse_qs(self.rfile.read(length).decode(), keep_blank_values=True, strict_parsing=True,
                          errors='strict', max_num_fields=16)
        if any(len(values) != 1 for values in fields.values()):
            raise ValueError('Duplicate form field')
        return {key: values[0] for key, values in fields.items()}

    def sign_in_page(self, status=200, error=''):
        key = self.server.secret
        token = issue(key, 'login', LOGIN_AGE)
        body = login_page(signature(key, 'csrf', token), error)
        self.reply(status, body, cookies=[(LOGIN, token, LOGIN_AGE)])

    def do_GET(self):
        try:
            address = self.trusted_client()
            url = urlsplit(self.path)
            if url.path == '/favicon.png':
                self.reply(200, FAVICON.read_bytes(), content_type='image/png')
                return
            if url.path not in ('/', '/login', *('/' + item for item in PAGES)):
                self.problem(404, 'Page not found')
                return
            state = self.call('snapshot', {})
            if state['locked']:
                self.reply(423, login_page(locked=True), cookies=[(SESSION, '', 0), (LOGIN, '', 0)])
                return
            key = self.server.secret
            session = self.cookie(SESSION)
            logged_in = valid(key, f'session:{state["epoch"]}', session)
            if url.path == '/login':
                if logged_in:
                    self.reply(303, location='/ips')
                else:
                    self.sign_in_page()
                return
            if not logged_in:
                self.reply(303, location='/login')
                return
            tab = url.path.removeprefix('/') or 'ips'
            query = parse_qs(url.query, max_num_fields=4)
            view, = query.get('state', ['active'])
            if view not in STATES:
                raise ValueError('Invalid state')
            self.reply(200, dashboard(state, tab, signature(key, 'csrf', session), view, address))
        except PermissionError:
            self.problem(403, 'Invalid administration request')
        except (ValueError, KeyError, TypeError, OSError):
            self.problem(503, 'Gateway policy is unavailable')

    def do_POST(self):
        try:
            address = self.trusted_client()
            if self.headers.get_all('Origin') != ['https://' + self.server.authority]:
                self.problem(403, 'Invalid form origin')
                return
            if self.path not in ('/login', '/logout', '/policy'):
                self.problem(404, 'Page not found')
                return
            form = self.form()
            with self.server.auth_serial:
                self.submit(form, address)
        except PermissionError:
            self.problem(403, 'Invalid administration request')
        except PolicyError as err:
            self.problem(409, str(err))
        except (ValueError, KeyError, TypeError):
            self.problem(400, 'Invalid form')
        except OSError:
            self.problem(503, 'Gateway policy is unavailable')

    def submit(self, form, address):
        snapshot = self.call('snapshot', {})
        if snapshot['locked']:
            self.reply(423, login_page(locked=True), cookies=[(SESSION, '', 0), (LOGIN, '', 0)])
            return
        key = self.server.secret
        login = self.path == '/login'
        purpose = 'login' if login else f'session:{snapshot["epoch"]}'
        token = self.cookie(LOGIN if login else SESSION)
        csrf = form.get('csrf', '')
        if not valid(key, purpose, token) or not re.fullmatch(r'[a-f0-9]{64}', csrf) or not hmac.compare_digest(csrf, signature(key, 'csrf', token)):
            self.problem(403, 'Invalid or expired form token')
            return
        if login:
            self.login(form, snapshot)
        elif self.path == '/logout':
            self.reply(303, location='/login', cookies=[(SESSION, '', 0)])
        else:
            self.policy_update(form, address, snapshot["epoch"])

    def login(self, form, snapshot):
        username, salt, digest = self.server.credentials
        supplied_user = form.get('username', '')
        password = form.get('password', '')
        if len(supplied_user) > 63 or len(password) > 256:
            correct = False
        else:
            correct_password = hmac.compare_digest(password_hash(password, salt), digest)
            correct_user = hmac.compare_digest(supplied_user.encode(), username.encode())
            correct = correct_password and correct_user
        result = self.call('login', {'correct': correct})
        if result['locked']:
            self.reply(423, login_page(locked=True), cookies=[(SESSION, '', 0), (LOGIN, '', 0)])
        elif result['authenticated']:
            epoch = result.get('epoch', snapshot['epoch'])
            session = issue(self.server.secret, f'session:{epoch}', SESSION_AGE)
            self.reply(303, location='/ips', cookies=[(SESSION, session, SESSION_AGE), (LOGIN, '', 0)])
        else:
            self.sign_in_page(401, 'Username or password is incorrect.')

    def policy_update(self, form, address, epoch):
        action = form['action']
        if action in ('create_mcp_token', 'revoke_mcp_token'):
            if form['page'] != MCP_PAGE:
                raise ValueError('Invalid policy page')
            if action == 'create_mcp_token':
                try:
                    expires_at = token_expiration(form['expires'])
                except ValueError as exc:
                    raise PolicyError('Enter an expiry in the future or leave it blank.') from exc
                result = self.call('token_create', {'epoch': epoch, 'label': form['label'], 'expires_at': expires_at})
                self.reply(201, created_mcp_token(result['token'], form['csrf']))
            else:
                self.call('token_revoke', {'epoch': epoch, 'id': form['id']})
                self.reply(303, location=f'/{MCP_PAGE}')
            return
        fields = {
            'add_source': ('ips', ('cidr',)),
            'add_my_ip': ('ips', ()),
            'remove_source': ('ips', ('id',)),
            'add_key': ('keys', ('public_key',)),
            'remove_key': ('keys', ('id',)),
            'save_target': ('servers', ('alias', 'address', 'port', 'user')),
            'remove_target': ('servers', ('alias',)),
        }
        tab, names = fields[action]
        if form['page'] != tab:
            raise ValueError('Invalid policy page')
        data = {name: form[name] for name in names}
        if action == 'add_my_ip':
            action = 'add_source'
            data['cidr'] = f'{address}/32'
        elif action == 'add_source' and '/' not in data['cidr']:
            data['cidr'] = f'{ipaddress.IPv4Address(data["cidr"])}/32'
        elif action == 'save_target':
            data['port'] = int(data['port'])
            if 'original_alias' in form:
                data['original_alias'] = form['original_alias']
        self.call('mutate', {'revision': int(form['revision']), 'epoch': epoch, 'action': action, 'data': data})
        self.reply(303, location='/' + tab)


def make_credentials(username, parser):
    if not USERNAME.fullmatch(username) or not sys.stdin.isatty():
        parser.error('Use a valid ASCII administrator username and an interactive terminal')
    password = getpass('Admin password: ')
    if not 16 <= len(password) <= 256:
        parser.error('Use 16 to 256 characters for the password')
    if not hmac.compare_digest(password.encode(), getpass('Confirm password: ').encode()):
        parser.error('Passwords do not match')
    salt = secrets.token_bytes(16)
    print(json.dumps({'username': username, 'salt': salt.hex(), 'hash': password_hash(password, salt).hex()}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest='command', required=True)
    setup = subparsers.add_parser('make-credentials')
    setup.add_argument('username')
    subparsers.add_parser('serve')
    args = parser.parse_args()
    if args.command == 'make-credentials':
        make_credentials(args.username, parser)
        return
    try:
        bind, port, authority, proxied, tls = listener('ADMIN', 18444)
        peer = proxy_ip() if proxied else None
    except ValueError as error:
        parser.error(str(error))
    credential_path = Path(os.environ.get('ADMIN_CREDENTIALS', '/config/admin-password.json'))
    control = os.environ.get('ADMIN_CONTROL_SOCKET', '/control/admin.sock')
    with AdminServer((bind, port), Handler) as server:
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(tls['ssl_certfile'], tls['ssl_keyfile'])
            server.tls = context
        server.authority = authority
        server.behind_proxy = proxied
        server.proxy_peer = peer
        server.control = control
        server.credentials = credentials(credential_path)
        server.secret = secrets.token_bytes(32)
        server.slots = threading.BoundedSemaphore(4)
        server.auth_serial = threading.Lock()
        print(f'Gateway admin listening on {"http" if proxied else "https"}://{bind}:{port}.', flush=True)
        server.serve_forever()


if __name__ == '__main__':
    main()
