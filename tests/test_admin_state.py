from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import ipaddress
from pathlib import Path
import tempfile
import unittest

from admin_state import INACTIVITY_SECONDS, PolicyStore, StaleRevision, effective_policy, key_identity


KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINNYjnvokU6dxr3CsYuM+Rz3+hj2WyhR4XkERartvf2d test"
TARGET = {"alias": "test", "address": "91.107.190.144", "port": 51322, "user": "root"}


class PolicyStateTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "policy.db"
        self.now = 1_000_000
        self.store = PolicyStore(self.path, clock=lambda: self.now)
        self.assertFalse(self.store.seeded())
        self.first = self.store.seed(["192.0.2.0/24", "192.0.2.1/32"], [KEY], [TARGET])
        self.assertTrue(self.store.seeded())

    def test_seed_does_not_restore_removed_targets_on_restart(self):
        snapshot = self.store.mutate(self.first["revision"], "remove_target", {"alias": "test"})
        reopened = PolicyStore(self.path)
        self.assertEqual(reopened.seed(["203.0.113.1/32"], [], [TARGET]), snapshot)
        self.assertEqual(effective_policy(snapshot), ([ipaddress.IPv4Network("192.0.2.0/24"),
                                                      ipaddress.IPv4Network("192.0.2.1/32")],
                                                      [KEY.rsplit(" ", 1)[0]], []))

    def test_expiry_counts_successful_use_per_key_and_source(self):
        expected_fingerprint = "SHA256:Kh686CSpm534cjHXizq4gKH48ZnbtuKS7rybyZ9PNDM"
        self.assertEqual(key_identity(KEY), expected_fingerprint)
        peers = self.store.usage_context("192.0.2.15", expected_fingerprint)
        self.assertEqual(len(peers[0]), 1)
        self.assertEqual(len(peers[1]), 1)
        self.now += INACTIVITY_SECONDS - 1
        self.assertTrue(self.store.record_use(peers))
        self.now += 1
        snapshot = self.store.expire()
        self.assertEqual([row["state"] for row in snapshot["sources"]], ["active", "expired"])
        self.assertEqual(snapshot["keys"][0]["state"], "active")
        self.assertEqual(snapshot["keys"][0]["last_used_at"], self.now - 1)
        self.now += INACTIVITY_SECONDS
        self.assertFalse(self.store.record_use(peers))
        self.assertEqual(effective_policy(self.store.expire())[:2], ([], []))

    def test_old_session_cannot_renew_reenrolled_key(self):
        old = self.store.usage_context("192.0.2.15", key_identity(KEY))
        changed = self.store.mutate(self.first["revision"], "remove_key", {"id": old[1][0]})
        fresh = self.store.mutate(changed["revision"], "add_key", {"public_key": KEY})
        self.assertEqual([row["state"] for row in fresh["keys"]], ["revoked", "active"])
        self.assertNotEqual(fresh["keys"][1]["id"], old[1][0])
        self.now += 30
        self.assertFalse(self.store.record_use(old))
        self.assertIsNone(self.store.snapshot()["keys"][1]["last_used_at"])

    def test_fourth_failure_locks_across_restart_and_old_epoch_cannot_mutate(self):
        initial = self.store.status()["epoch"]
        for count in range(1, 4):
            self.assertEqual(self.store.login_attempt(False), {
                "failures": count, "locked": False, "epoch": initial, "authenticated": False,
            })
        locked = self.store.login_attempt(False)
        self.assertTrue(locked["locked"])
        reopened = PolicyStore(self.path)
        self.assertFalse(reopened.login_attempt(True)["authenticated"])
        with self.assertRaisesRegex(ValueError, "session"):
            reopened.mutate(self.first["revision"], "remove_target", {"alias": "test"}, expected_epoch=initial)
        reset = reopened.reset_login_lock()
        self.assertGreater(reset["epoch"], locked["epoch"])
        self.assertTrue(reopened.login_attempt(True)["authenticated"])
        with self.assertRaisesRegex(ValueError, "session"):
            reopened.mutate(self.first["revision"], "remove_target", {"alias": "test"}, expected_epoch=initial)

    def test_runtime_rollback_restores_pre_edit_policy(self):
        calls = []
        published = []

        def activate(snapshot):
            calls.append(deepcopy(snapshot))
            if snapshot["revision"] > self.first["revision"]:
                raise RuntimeError("no listener")

        self.store.activate = activate
        self.store.after_commit = published.append
        with self.assertRaisesRegex(RuntimeError, "no listener"):
            self.store.mutate(self.first["revision"], "remove_target", {"alias": "test"})
        self.assertEqual(self.store.snapshot(), self.first)
        self.assertEqual(calls[-1], self.first)
        self.assertEqual(published, [self.first])

    def test_post_commit_failure_does_not_restore_stale_policy(self):
        applied = []
        self.store.activate = applied.append
        other = PolicyStore(self.path)

        def publish(snapshot):
            self.assertEqual(other.snapshot(), snapshot)
            raise RuntimeError("could not publish")

        self.store.after_commit = publish
        with self.assertRaisesRegex(RuntimeError, "could not publish"):
            self.store.mutate(self.first["revision"], "remove_target", {"alias": "test"})
        self.assertEqual(applied, [self.store.snapshot()])
        self.assertEqual(self.store.snapshot()["targets"], [])

    def test_concurrent_same_revision_allows_one_writer(self):
        revision = self.first["revision"]

        def update(cidr):
            try:
                self.store.mutate(revision, "add_source", {"cidr": cidr})
            except StaleRevision:
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(update, ["203.0.113.1/32", "203.0.113.2/32"]))
        self.assertEqual(sorted(outcomes), [False, True])
        self.assertEqual(self.store.snapshot()["revision"], revision + 1)

    def test_combined_source_default_route_is_rejected(self):
        policy = self.store.mutate(self.first["revision"], "add_source", {"cidr": "0.0.0.0/1"})
        with self.assertRaisesRegex(ValueError, "all IPv4"):
            self.store.mutate(policy["revision"], "add_source", {"cidr": "128.0.0.0/1"})
        self.assertEqual(self.store.snapshot(), policy)


if __name__ == "__main__":
    unittest.main()
