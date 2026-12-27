"""Versioned SSH policy, inactivity leases, and the admin login circuit breaker."""

import base64
from binascii import Error as Base64Error
from contextlib import contextmanager
from copy import deepcopy
from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import re
from secrets import token_urlsafe
import sqlite3
import threading
import time
import uuid

from runtime import mcp_sources, port, public_key, source_cidr, target_address


INACTIVITY_SECONDS = 7 * 24 * 60 * 60
MAX_LOGIN_FAILURES = 4
LIST_LIMITS = {"sources": 100, "keys": 100, "targets": 250}
TARGET_FIELDS = {"alias", "address", "port", "user"}
ALIAS = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
USER = re.compile(r"[a-z_][a-z0-9_-]{0,30}\$?")
LEGACY_AGENT = re.compile(r"[A-Za-z0-9_.-]{1,63}")
TOKEN_DIGEST = re.compile(r"[a-f0-9]{64}")
TOKEN_ID = re.compile(r"[a-f0-9]{32}")
MAX_TOKEN_EXPIRY = 253402300799  # 9999-12-31T23:59:59Z
EMPTY_POLICY = {"revision": 0, "sources": [], "keys": [], "targets": []}


class StaleRevision(ValueError):
    """The browser edited a different policy revision."""


def effective_policy(snapshot):
    """Return the active entries in the shape used by the existing gateway."""
    return (
        [source_cidr(item["cidr"]) for item in snapshot["sources"] if item["state"] == "active"],
        [public_key(item["public_key"]) for item in snapshot["keys"] if item["state"] == "active"],
        deepcopy(snapshot["targets"]),
    )


def key_identity(value):
    """Validate the OpenSSH key envelope and return the sshd-style fingerprint."""
    if not isinstance(value, str) or len(value) > 8192:
        raise ValueError("Expected an OpenSSH public key of at most 8192 characters")
    algorithm, encoded = public_key(value).split()
    try:
        raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True)
    except Base64Error as error:
        raise ValueError("Invalid OpenSSH public key encoding") from error
    length = int.from_bytes(raw[:4], "big")
    if len(raw) <= 4 + length or raw[4:4 + length] != algorithm.encode("ascii"):
        raise ValueError("OpenSSH public key type does not match its data")
    return "SHA256:" + base64.b64encode(sha256(raw).digest()).decode("ascii").rstrip("=")


def clean_target(row):
    if row.keys() != TARGET_FIELDS:
        raise ValueError("A target requires alias, address, port and user")
    alias = row["alias"]
    user = row["user"]
    if not isinstance(alias, str) or not ALIAS.fullmatch(alias):
        raise ValueError("Expected a lowercase target alias")
    if not isinstance(user, str) or not USER.fullmatch(user):
        raise ValueError("Expected a safe destination username")
    return {"alias": alias, "address": str(target_address(row["address"])),
            "port": port(row["port"]), "user": user}


def lease(now, **fields):
    return {"id": uuid.uuid4().hex, "state": "active", "created_at": now,
            "last_used_at": None, "ended_at": None, **fields}


def lease_deadline(row):
    last_used = row["last_used_at"]
    return (row["created_at"] if last_used is None else last_used) + INACTIVITY_SECONDS


def key_entry(value, now):
    fingerprint = key_identity(value)
    normalized = " ".join(value.strip().split(maxsplit=2))
    return lease(now, public_key=normalized, fingerprint=fingerprint)


def change_policy(policy, action, payload, now):
    """Validate and apply one user action to a copy of the stored policy."""
    if not isinstance(payload, dict):
        raise ValueError("Invalid policy action data")
    if action in ("add_source", "add_key"):
        field = "sources" if action == "add_source" else "keys"
        expected = "cidr" if action == "add_source" else "public_key"
        if payload.keys() != {expected}:
            raise ValueError("Invalid policy action fields")
        row = (lease(now, cidr=str(source_cidr(payload[expected]))) if action == "add_source"
               else key_entry(payload[expected], now))
        identity = "cidr" if action == "add_source" else "fingerprint"
        if any(other["state"] == "active" and other[identity] == row[identity] for other in policy[field]):
            return
        policy[field].append(row)
        return
    if action in ("remove_source", "remove_key"):
        field = "sources" if action == "remove_source" else "keys"
        if payload.keys() != {"id"}:
            raise ValueError("Invalid policy action fields")
        for row in policy[field]:
            if row["id"] == payload["id"] and row["state"] == "active":
                row.update(state="revoked", ended_at=now)
                return
        raise ValueError("Active entry not found")
    if action == "save_target":
        body = payload.copy()
        prior = body.pop("original_alias", "")
        if not isinstance(prior, str) or (prior and not ALIAS.fullmatch(prior)):
            raise ValueError("Invalid existing target alias")
        target = clean_target(body)
        for index, row in enumerate(policy["targets"]):
            if row["alias"] == prior:
                policy["targets"][index] = target
                return
        if prior:
            raise ValueError("Target to edit was not found")
        policy["targets"].append(target)
        return
    if action == "remove_target":
        if payload.keys() != {"alias"}:
            raise ValueError("Invalid policy action fields")
        before = policy["targets"]
        policy["targets"] = [row for row in before if row["alias"] != payload["alias"]]
        if len(before) == len(policy["targets"]):
            raise ValueError("Target not found")
        return
    raise ValueError("Unknown policy action")


def validate_active_policy(policy):
    sources, keys, targets = effective_policy(policy)
    for field, values in (("sources", sources), ("keys", keys), ("targets", targets)):
        if len(values) > LIST_LIMITS[field]:
            raise ValueError(f"Too many active {field}")
    if any(not net.prefixlen for net in ipaddress.collapse_addresses(sources)):
        raise ValueError("Combined SSH sources must not cover all IPv4")
    if len({row["alias"] for row in targets}) != len(targets):
        raise ValueError("Duplicate target alias")


class PolicyStore:
    """The gateway owns the database and serializes edits with runtime activation."""

    def __init__(self, path, activate=None, clock=time.time, *, after_commit=None):
        self.path = Path(path)
        self.activate = activate
        self.after_commit = after_commit
        self.before_token_commit = None
        self.after_token_commit = None
        self.clock = clock
        self._lock = threading.RLock()
        with self._connection(write=True) as db:
            db.execute("CREATE TABLE IF NOT EXISTS policy (id INTEGER PRIMARY KEY CHECK (id = 1), body TEXT NOT NULL)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS login_guard (id INTEGER PRIMARY KEY CHECK (id = 1), "
                "failures INTEGER NOT NULL, locked INTEGER NOT NULL, epoch INTEGER NOT NULL)"
            )
            db.execute("INSERT OR IGNORE INTO login_guard VALUES (1, 0, 0, 1)")
            db.execute("CREATE TABLE IF NOT EXISTS migrations (name TEXT PRIMARY KEY NOT NULL)")
            db.execute(
                "CREATE TABLE IF NOT EXISTS mcp_tokens (id TEXT PRIMARY KEY NOT NULL, "
                "name TEXT NOT NULL, sha256 TEXT UNIQUE NOT NULL, created_at INTEGER NOT NULL, "
                "expires_at INTEGER, revoked_at INTEGER)"
            )

    @contextmanager
    def _connection(self, write=False):
        with self._lock:
            db = sqlite3.connect(self.path, isolation_level=None, timeout=10)
            try:
                if write:
                    db.execute("BEGIN IMMEDIATE")
                yield db
                if write:
                    db.commit()
            except BaseException:
                if write:
                    db.rollback()
                raise
            finally:
                db.close()

    @staticmethod
    def _read(db):
        row = db.execute("SELECT body FROM policy WHERE id = 1").fetchone()
        return json.loads(row[0]) if row is not None else None

    @staticmethod
    def _write(db, snapshot):
        db.execute(
            "INSERT INTO policy (id, body) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET body=excluded.body",
            (json.dumps(snapshot, separators=(",", ":"), ensure_ascii=True),),
        )

    def _policy_update(self, callback, *, allow_seed=False, expected_epoch=None):
        attempted = False
        previous = None
        # Keep the application lock across commit and any runtime restoration.
        with self._lock:
            try:
                with self._connection(write=True) as db:
                    if expected_epoch is not None:
                        self._require_epoch(db, expected_epoch)
                    previous = self._read(db)
                    if previous is None and not allow_seed:
                        raise ValueError("Policy has not been seeded")
                    proposed = callback(deepcopy(previous))
                    if proposed == previous:
                        return previous
                    validate_active_policy(proposed)
                    proposed["revision"] = (previous["revision"] if previous is not None else 0) + 1
                    self._write(db, proposed)
                    if self.activate is not None:
                        attempted = True
                        self.activate(deepcopy(proposed))
            except BaseException:
                if attempted:
                    restore = previous if previous is not None else EMPTY_POLICY
                    self.activate(deepcopy(restore))
                    if self.after_commit is not None:
                        self.after_commit(deepcopy(restore))
                raise
            # The database transaction is already durable. A publication failure
            # must fail closed in the caller, which can reapply this revision at startup.
            if self.after_commit is not None:
                self.after_commit(deepcopy(proposed))
            return proposed

    def _require_epoch(self, db, expected_epoch):
        guard = self._guard(db)
        if type(expected_epoch) is not int or guard["locked"] or guard["epoch"] != expected_epoch:
            raise ValueError("Your admin session is no longer active")

    @staticmethod
    def _token_metadata(row, now):
        identifier, name, created, expiry, revoked = row
        state = "active"
        if revoked is not None:
            state = "revoked"
        elif expiry is not None and expiry <= now:
            state = "expired"
        return {"id": identifier, "name": name, "created_at": created,
                "expires_at": expiry, "revoked_at": revoked, "state": state}

    def tokens_seeded(self):
        with self._connection() as db:
            return self._tokens_seeded(db)

    @staticmethod
    def _tokens_seeded(db):
        return db.execute("SELECT 1 FROM migrations WHERE name = 'mcp_grants'").fetchone() is not None

    def seed_tokens(self, grants):
        """Import existing credential hashes once, including an empty migration."""
        with self._connection(write=True) as db:
            if self._tokens_seeded(db):
                return
            if not isinstance(grants, list):
                raise ValueError("MCP grants must be an array")
            now = int(self.clock())
            names, digests = set(), set()
            for row in grants:
                if not isinstance(row, dict) or row.keys() not in ({"agent", "sha256"}, {"agent", "sha256", "aliases"}):
                    raise ValueError("Invalid MCP grant fields")
                name, digest = row["agent"], row["sha256"]
                if (not isinstance(name, str) or not LEGACY_AGENT.fullmatch(name) or name in names
                        or not isinstance(digest, str) or not TOKEN_DIGEST.fullmatch(digest) or digest in digests):
                    raise ValueError("Invalid or duplicate MCP credential")
                scope = row.get("aliases")
                if scope is not None and (not isinstance(scope, list)
                        or any(not isinstance(alias, str) or not ALIAS.fullmatch(alias) for alias in scope)
                        or len(set(scope)) != len(scope)):
                    raise ValueError("Invalid MCP scope")
                db.execute("INSERT INTO mcp_tokens (id,name,sha256,created_at) VALUES (?,?,?,?)",
                           (uuid.uuid4().hex, name, digest, now))
                names.add(name)
                digests.add(digest)
            db.execute("INSERT INTO migrations VALUES ('mcp_grants')")

    def tokens(self):
        now = int(self.clock())
        with self._connection() as db:
            rows = db.execute("SELECT id,name,created_at,expires_at,revoked_at FROM mcp_tokens "
                              "ORDER BY created_at DESC, id").fetchall()
            return [self._token_metadata(row, now) for row in rows]

    def authorize_inventory(self, source, digest, *, ready):
        if not isinstance(digest, str) or not TOKEN_DIGEST.fullmatch(digest):
            raise ValueError("Invalid MCP token digest")
        with self._connection() as db:
            if not ready() or not self._tokens_seeded(db):
                raise ValueError("The gateway policy is unavailable")
            sources, _, targets = effective_policy(self._read(db))
            if not any(source in network for network in mcp_sources(sources, allow_public=True)):
                raise PermissionError("Source address is not allowed")
            active = db.execute(
                "SELECT 1 FROM mcp_tokens WHERE sha256 = ? AND revoked_at IS NULL "
                "AND (expires_at IS NULL OR expires_at > ?)", (digest, int(self.clock())),
            ).fetchone()
            return targets if active else None

    def token_digests(self):
        with self._connection() as db:
            if not self._tokens_seeded(db):
                raise ValueError("MCP credential migration has not finished")
            rows = db.execute("SELECT sha256,expires_at FROM mcp_tokens WHERE revoked_at IS NULL").fetchall()
            return [{"sha256": digest, "expires_at": expiry} for digest, expiry in rows]

    def _token_update(self, edit, expected_epoch):
        publication_withdrawn = False
        with self._lock:
            try:
                with self._connection(write=True) as db:
                    self._require_epoch(db, expected_epoch)
                    if not self._tokens_seeded(db):
                        raise ValueError("MCP credential migration has not finished")
                    result = edit(db)
                    if self.before_token_commit is not None:
                        publication_withdrawn = True
                        self.before_token_commit()
            except BaseException:
                if publication_withdrawn and self.after_token_commit is not None:
                    self.after_token_commit()
                raise
            if self.after_token_commit is not None:
                self.after_token_commit()
            return result

    def create_token(self, name, expires_at, *, expected_epoch):
        if (not isinstance(name, str) or not name.strip() or len(name.strip()) > 80
                or not name.isprintable()):
            raise ValueError("Enter a printable token name of at most 80 characters")
        now = int(self.clock())
        if expires_at is not None and (type(expires_at) is not int or not now < expires_at <= MAX_TOKEN_EXPIRY):
            raise ValueError("Token expiration must be in the future")
        value = token_urlsafe(32)
        digest = sha256(value.encode("ascii")).hexdigest()
        identifier = uuid.uuid4().hex
        name = name.strip()

        def insert(db):
            db.execute("INSERT INTO mcp_tokens (id,name,sha256,created_at,expires_at) VALUES (?,?,?,?,?)",
                       (identifier, name, digest, now, expires_at))
            return {**self._token_metadata((identifier, name, now, expires_at, None), now), "token": value}

        return self._token_update(insert, expected_epoch)

    def revoke_token(self, identifier, *, expected_epoch):
        if not isinstance(identifier, str) or not TOKEN_ID.fullmatch(identifier):
            raise ValueError("Invalid MCP token identifier")
        now = int(self.clock())

        def revoke(db):
            row = db.execute("SELECT id,name,created_at,expires_at,revoked_at FROM mcp_tokens WHERE id=?",
                             (identifier,)).fetchone()
            if row is None:
                raise ValueError("MCP token not found")
            if row[-1] is None:
                db.execute("UPDATE mcp_tokens SET revoked_at=? WHERE id=?", (now, identifier))
                row = (*row[:-1], now)
            return self._token_metadata(row, now)

        return self._token_update(revoke, expected_epoch)

    def seed(self, sources, keys, targets):
        """Import existing configuration once without resetting last-use or login state."""
        def initial_or_existing(previous):
            if previous is not None:
                return previous
            now = int(self.clock())
            policy = deepcopy(EMPTY_POLICY)
            for source in sources:
                change_policy(policy, "add_source", {"cidr": str(source)}, now)
            for key in keys:
                change_policy(policy, "add_key", {"public_key": key}, now)
            policy["targets"] = [clean_target(row) for row in targets]
            return policy

        return self._policy_update(initial_or_existing, allow_seed=True)

    def snapshot(self):
        with self._connection() as db:
            policy = self._read(db)
            if policy is None:
                raise ValueError("Policy has not been seeded")
            return policy

    def seeded(self):
        with self._connection() as db:
            return db.execute("SELECT 1 FROM policy WHERE id = 1").fetchone() is not None

    def mutate(self, expected_revision, action, payload, *, expected_epoch=None):
        def updated(previous):
            if type(expected_revision) is not int or previous["revision"] != expected_revision:
                raise StaleRevision("Policy changed. Reload the page before editing.")
            change_policy(previous, action, payload, int(self.clock()))
            return previous

        return self._policy_update(updated, expected_epoch=expected_epoch)

    def expire(self, now=None):
        now = int(self.clock() if now is None else now)

        def expired(previous):
            for row in (*previous["sources"], *previous["keys"]):
                if row["state"] == "active" and lease_deadline(row) <= now:
                    row.update(state="expired", ended_at=now)
            return previous

        return self._policy_update(expired)

    def usage_context(self, source, fingerprint):
        """Capture enrollment IDs once; a later re-enrollment cannot inherit session use."""
        now = int(self.clock())
        peer = ipaddress.IPv4Address(source)
        policy = self.snapshot()
        sources = tuple(row["id"] for row in policy["sources"]
                        if row["state"] == "active" and lease_deadline(row) > now
                        and peer in ipaddress.IPv4Network(row["cidr"]))
        keys = tuple(row["id"] for row in policy["keys"]
                     if row["state"] == "active" and lease_deadline(row) > now
                     and row["fingerprint"] == fingerprint)
        return sources, keys

    def record_use(self, context, now=None):
        """Record a confirmed channel open for the captured authorized source and key."""
        now = int(self.clock() if now is None else now)
        sources, keys = context
        with self._connection(write=True) as db:
            policy = self._read(db)
            if policy is None:
                return False
            matches = [
                [row for row in policy[field]
                 if row["id"] in ids and row["state"] == "active" and lease_deadline(row) > now]
                for field, ids in (("sources", sources), ("keys", keys))
            ]
            if not all(matches):
                return False
            changed = False
            for row in (*matches[0], *matches[1]):
                if row["last_used_at"] is None or row["last_used_at"] < now:
                    row["last_used_at"] = now
                    changed = True
            if changed:
                self._write(db, policy)
            return True

    @staticmethod
    def _guard(db):
        failures, locked, epoch = db.execute(
            "SELECT failures, locked, epoch FROM login_guard WHERE id = 1"
        ).fetchone()
        return {"failures": failures, "locked": bool(locked), "epoch": epoch}

    def status(self):
        with self._connection() as db:
            return self._guard(db)

    def login_attempt(self, successful):
        if type(successful) is not bool:
            raise ValueError("Login result must be boolean")
        with self._connection(write=True) as db:
            guard = self._guard(db)
            if guard["locked"]:
                return {**guard, "authenticated": False}
            failures = 0 if successful else guard["failures"] + 1
            locked = failures >= MAX_LOGIN_FAILURES
            epoch = guard["epoch"] + int(locked)
            db.execute(
                "UPDATE login_guard SET failures=?, locked=?, epoch=? WHERE id=1",
                (failures, int(locked), epoch),
            )
            return {"failures": failures, "locked": locked, "epoch": epoch,
                    "authenticated": successful}

    def reset_login_lock(self):
        with self._connection(write=True) as db:
            db.execute("UPDATE login_guard SET failures=0, locked=0, epoch=epoch+1 WHERE id=1")
            return self._guard(db)
