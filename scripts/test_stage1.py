"""Offline authorization invariant tests. All fixture values are ordinary daily sentences."""
import sqlite3
import tempfile
import threading
import unittest
import vault
from pathlib import Path

MIGRATION = Path(__file__).resolve().parents[1] / 'migrations/0003_authorizations.sql'


class Stage1(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dbpath = Path(self.tmp.name) / 'test.db'
        self.db = sqlite3.connect(self.dbpath)
        self.db.executescript('''CREATE TABLE submissions (receipt TEXT PRIMARY KEY, ciphertext TEXT NOT NULL,
            wrapped_key TEXT NOT NULL, iv TEXT NOT NULL, expires_at INTEGER NOT NULL);
            CREATE TABLE vault_state (id INTEGER PRIMARY KEY, public_jwk TEXT, session_id TEXT, active_until INTEGER);
            INSERT INTO vault_state VALUES (1, 'public', 'session', unixepoch()+1800);''')
        self.db.executescript(MIGRATION.read_text())
        self.db.execute("INSERT INTO authorizations (id, session_id, name, action, digest, expires_at) VALUES ('auth', 'session', 'daily-note', 'add', 'digest', unixepoch()+300)")
        self.db.commit()

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def submit(self, db, receipt='one', name='daily-note', action='add'):
        return db.execute('''INSERT INTO submissions (receipt,ciphertext,wrapped_key,iv,expires_at,authorization_id)
          SELECT ?, 'Today I watered the plants.', 'I took a walk.', 'The sky is clear.', unixepoch()+900, a.id
          FROM authorizations a JOIN vault_state v ON v.id=1
          WHERE a.digest='digest' AND a.session_id=v.session_id AND a.name=? AND a.action=?
            AND a.revoked=0 AND a.consumed=0 AND a.attempts<5 AND a.expires_at>unixepoch()
            AND v.active_until>unixepoch() ON CONFLICT DO NOTHING''', (receipt, name, action)).rowcount

    def test_replay_and_claim_remain_consumed(self):
        self.assertEqual(self.submit(self.db), 1)
        self.db.execute("DELETE FROM submissions WHERE receipt='one'")
        self.assertEqual(self.submit(self.db, 'two'), 0)

    def test_binding_revocation_expiry_attempts(self):
        self.assertEqual(self.submit(self.db, name='other-note'), 0)
        self.assertEqual(self.submit(self.db, action='modify'), 0)
        for sql in ("UPDATE authorizations SET revoked=1", "UPDATE authorizations SET expires_at=0", "UPDATE authorizations SET attempts=5"):
            self.db.execute(sql)
            self.assertEqual(self.submit(self.db), 0)
            self.db.execute("UPDATE authorizations SET revoked=0, expires_at=unixepoch()+300, attempts=0")

    def test_local_no_clobber_and_modify_approval(self):
        original = vault.SECRETS
        vault.SECRETS = Path(self.tmp.name) / 'items'
        try:
            path = vault.check_target('daily-note', 'add')
            vault.atomic_file(path, b'Today I took a walk.', 'add')
            with self.assertRaises(vault.VaultError):
                vault.check_target('daily-note', 'add')
            with self.assertRaises(FileExistsError):
                vault.atomic_file(path, b'Today I watered the plants.', 'add')
            self.assertEqual(path.read_bytes(), b'Today I took a walk.')
            with self.assertRaises(vault.VaultError):
                vault.check_target('daily-note', 'modify')
            self.assertEqual(vault.check_target('daily-note', 'modify', True), path)
            with self.assertRaises(vault.VaultError):
                vault.check_target('../daily-note', 'add')
        finally:
            vault.SECRETS = original

    def test_returning_reports_insert_not_trigger_update(self):
        sql = '''INSERT INTO submissions (receipt,ciphertext,wrapped_key,iv,expires_at,authorization_id)
          SELECT ?, 'Today I watered the plants.', 'I took a walk.', 'The sky is clear.',
            unixepoch()+900, a.id FROM authorizations a JOIN vault_state v ON v.id=1
          WHERE a.digest='digest' AND a.session_id=v.session_id AND a.consumed=0
            AND v.active_until>unixepoch() ON CONFLICT DO NOTHING RETURNING receipt'''
        before = self.db.total_changes
        self.assertEqual(self.db.execute(sql, ('one',)).fetchone(), ('one',))
        # The insertion fires a second write (consumed=1); meta.changes is not
        # a reliable way to distinguish success from rejection on D1.
        self.assertGreater(self.db.total_changes - before, 1)
        self.assertEqual(self.db.execute(sql, ('two',)).fetchone(), None)
        self.assertEqual(self.db.execute('SELECT consumed FROM authorizations').fetchone(), (1,))

    def test_concurrent_only_one(self):
        self.db.commit()
        barrier = threading.Barrier(2)
        outcomes = []
        def run(n):
            conn = sqlite3.connect(self.dbpath, timeout=5)
            barrier.wait()
            outcomes.append(self.submit(conn, str(n)))
            conn.commit()
            conn.close()
        threads = [threading.Thread(target=run, args=(i,)) for i in range(2)]
        for thread in threads: thread.start()
        for thread in threads: thread.join()
        self.assertEqual(sorted(outcomes), [0, 1])


if __name__ == '__main__':
    unittest.main()
